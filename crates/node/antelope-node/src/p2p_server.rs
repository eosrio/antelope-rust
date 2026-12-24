//! Pure-Rust, zero-`unsafe` Antelope binary P2P server (`net_plugin` wire protocol).
//!
//! Speaks Spring `net_plugin` binary framing (`[u32 LE len][fc::raw net_message]`) over
//! `tokio::net::TcpListener`, enforcing:
//! - **`SB-06`** strict incoming frame size ceiling (`max_frame_bytes`, default `8 MiB`) checked
//!   before allocating any buffer,
//! - Bounded concurrent peer connections (`max_peers`),
//! - Per-peer token-bucket rate limiting (`max_messages_per_sec_per_peer`): a handshaked peer
//!   over the limit is slowed down, not disconnected. Its transactions are dropped and its other
//!   messages wait for the bucket, so it is not read from meanwhile (TCP backpressure),
//! - Explicit handshake / payload read / write timeouts (`io_timeout`),
//! - Exact `chain_id`, self-connection, and duplicate `node_id` deduplication via shared
//!   [`PeerRegistry`], sending `go_away_message` (`WrongChain`, `SelfConnect`, `Duplicate`),
//! - Separate per-peer high-priority consensus/control and bounded low-priority transaction
//!   outbound queues drained with biased priority selection so transaction floods never starve
//!   or drop blocks, Savanna votes, or control replies,
//! - Configurable per-peer / listener / IP / CIDR / `node_id` transaction gossip isolation
//!   ([`PeerGossipPolicy`]) for BP-only peering,
//! - Byte-bounded inbound event queue (PRR-050): every block / transaction / vote handed to the
//!   node runtime is charged its raw plus decoded bytes against a per-connection share and a
//!   listener-wide budget; a connection whose share is used up is not read from until the
//!   runtime drains it (TCP backpressure), so consensus frames are never dropped,
//! - Block streaming for `sync_request_message` and `request_message` via [`BlockProvider`],
//! - Live broadcast and inbound relay of `signed_block`, `packed_transaction`, and `vote_message`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_primitives::{Checksum256, FcEncode, FcWriter, WirePublicKey, WireSignature};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError, mpsc, watch};
use tokio::task::JoinHandle;

#[path = "p2p_topology.rs"]
mod topology_transport;
pub(crate) use topology_transport::{
    PendingKeepalive, TopologyArrivals, TopologySession, TopologyTransport,
};

use crate::bp_peering::transport::{self as bp, BpTransport, Mode as BpMode};
use crate::p2p::{
    DEFAULT_MAX_FRAME_BYTES, GoAwayMessage, GoAwayReason, HandshakeMessage, IdListMode,
    LIGHT_CLIENT_NETWORK_VERSION, NetMessage, NoticeMessage, P2pError, PROTO_VERSION_BASE,
    PROTO_VERSION_BLOCK_RANGE, RequestMessage, SelectIds, SignedBlock, SyncRequestMessage,
    TimeMessage, VoteMessage, WirePqVoteMessage, generate_ephemeral_node_id,
};

/// Default per-peer consensus queue capacity (blocks, votes, control replies), in frames: only a
/// backstop, the byte budget [`DEFAULT_PEER_CONSENSUS_QUEUE_BYTES`] is the real limit (PRR-049).
pub(crate) const DEFAULT_PEER_CONSENSUS_QUEUE: usize = 16_384;
/// Default bytes of broadcast blocks and votes one peer may have queued (PRR-049), as Spring's
/// write queue limit (`2 * def_max_write_queue_size`, 80 MiB, `net_plugin.cpp`). A peer whose
/// queue cannot take a broadcast block or vote has fallen behind on consensus traffic and is
/// disconnected so it resyncs, as Spring gives up on a connection whose write queue is full; the
/// frame is never silently skipped. Frames are shared between peers, so this bounds the backlog
/// of one slow peer, not a copy per peer.
pub(crate) const DEFAULT_PEER_CONSENSUS_QUEUE_BYTES: usize = 80 * 1024 * 1024;
/// Default per-peer transaction queue capacity, in frames (backstop of the byte budget).
/// Transactions are the only frames dropped when a peer's queue is full.
pub(crate) const DEFAULT_PEER_TX_QUEUE: usize = 4_096;
/// Default bytes of broadcast transactions one peer may have queued (PRR-049). Separate from the
/// consensus budget, so transactions can never crowd out blocks or votes.
pub(crate) const DEFAULT_PEER_TX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// Per-peer queue of blocks served for the peer's `sync_request_message` / `request_message`
/// (PRR-049), in frames. Serving waits for room in it (backpressure on the serving task only),
/// so a peer syncing from us never fills its live consensus queue.
pub(crate) const DEFAULT_PEER_SYNC_QUEUE: usize = 32;
/// Bytes of served blocks one peer may have queued (PRR-049); a single frame larger than this is
/// still served, alone.
pub(crate) const DEFAULT_PEER_SYNC_QUEUE_BYTES: usize = 16 * 1024 * 1024;

/// One frame queued for a connection's writer task. Broadcast and served-sync frames hold
/// their share of the peer's queue byte budget until the writer has written them (PRR-049).
pub(crate) struct OutFrame {
    bytes: Arc<[u8]>,
    _charge: Option<OwnedSemaphorePermit>,
}

impl OutFrame {
    /// The complete wire frame (length prefix included).
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<Vec<u8>> for OutFrame {
    fn from(frame: Vec<u8>) -> Self {
        Self {
            bytes: frame.into(),
            _charge: None,
        }
    }
}

impl std::fmt::Debug for OutFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutFrame")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// Why [`PeerQueue::try_enqueue`] could not queue a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnqueueError {
    /// The queue's byte budget (or frame backstop) is used up: the peer is not keeping up.
    Full,
    /// The connection is gone.
    Closed,
}

/// Sending side of one of a connection's priority queues (PRR-049): a bounded channel whose
/// frames are additionally weighted by their size against a per-queue byte budget, closer to
/// Spring's write queue (which counts bytes, not messages) than a frame count. Control replies
/// ([`Self::send`]) are not charged: the connection produces at most one per message it reads.
#[derive(Clone)]
pub(crate) struct PeerQueue {
    tx: mpsc::Sender<OutFrame>,
    bytes: Arc<Semaphore>,
    budget: usize,
}

impl PeerQueue {
    /// A queue of at most `frames` frames and `budget_bytes` bytes, and its receiving side.
    pub(crate) fn channel(frames: usize, budget_bytes: usize) -> (Self, mpsc::Receiver<OutFrame>) {
        let budget = budget_bytes
            .clamp(1, u32::MAX as usize)
            .min(Semaphore::MAX_PERMITS);
        let (tx, rx) = mpsc::channel(frames.max(1));
        (
            Self {
                tx,
                bytes: Arc::new(Semaphore::new(budget)),
                budget,
            },
            rx,
        )
    }

    /// Bytes a frame of `len` bytes is charged: its size, capped at the whole budget so a single
    /// frame larger than the budget still fits into an empty queue.
    fn charge_for(&self, len: usize) -> u32 {
        u32::try_from(len.clamp(1, self.budget)).unwrap_or(u32::MAX)
    }

    /// Queues a broadcast frame without waiting, charging its size against the byte budget.
    pub(crate) fn try_enqueue(&self, frame: &Arc<[u8]>) -> Result<(), EnqueueError> {
        let permit =
            match Arc::clone(&self.bytes).try_acquire_many_owned(self.charge_for(frame.len())) {
                Ok(p) => p,
                Err(TryAcquireError::NoPermits) => return Err(EnqueueError::Full),
                Err(TryAcquireError::Closed) => return Err(EnqueueError::Closed),
            };
        self.tx
            .try_send(OutFrame {
                bytes: Arc::clone(frame),
                _charge: Some(permit),
            })
            .map_err(|e| match e {
                mpsc::error::TrySendError::Full(_) => EnqueueError::Full,
                mpsc::error::TrySendError::Closed(_) => EnqueueError::Closed,
            })
    }

    /// Queues a frame, waiting for room in both the byte budget and the channel (served sync
    /// blocks: backpressure on the serving task only). `Err` when the connection is gone.
    pub(crate) async fn send_charged(&self, frame: Vec<u8>) -> Result<(), EnqueueError> {
        let permit = Arc::clone(&self.bytes)
            .acquire_many_owned(self.charge_for(frame.len()))
            .await
            .map_err(|_| EnqueueError::Closed)?;
        self.tx
            .send(OutFrame {
                bytes: frame.into(),
                _charge: Some(permit),
            })
            .await
            .map_err(|_| EnqueueError::Closed)
    }

    /// Queues an uncharged control frame (handshake, `time_message`, `go_away`, sync request).
    pub(crate) async fn send(&self, frame: Vec<u8>) -> Result<(), EnqueueError> {
        self.tx
            .send(frame.into())
            .await
            .map_err(|_| EnqueueError::Closed)
    }

    /// Completes when the receiving writer task has exited.
    pub(crate) async fn closed(&self) {
        self.tx.closed().await;
    }

    /// Completes once every charged frame queued so far has been written (or dropped with the
    /// connection): the whole byte budget is free again.
    pub(crate) async fn drained(&self) {
        let all = u32::try_from(self.budget).unwrap_or(u32::MAX);
        let _ = Arc::clone(&self.bytes).acquire_many_owned(all).await;
    }

    /// Bytes currently charged to this queue (tests).
    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.budget - self.bytes.available_permits()
    }
}

/// Spring `p2p-keepalive-interval-ms` default: a `time_message` ping is sent to every handshaked
/// peer this often.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Spring heartbeat timeout (`2 * p2p-keepalive-interval-ms`): a handshaked connection that sent
/// nothing for this long is closed (PRR-048). Spring peers ping every keepalive interval, so only
/// dead or squatting connections reach it.
pub const DEFAULT_IDLE_TIMEOUT: Duration = idle_timeout_for_keepalive(DEFAULT_KEEPALIVE_INTERVAL);

/// Heartbeat timeout derived from a keepalive interval the way Spring does
/// (`connections_manager::init(2 * p2p-keepalive-interval-ms)`): a connection that sent nothing
/// for two keepalive intervals is closed. We ping every keepalive interval and a peer answers
/// every ping, so a live peer never reaches it whatever its own keepalive interval is.
#[must_use]
pub const fn idle_timeout_for_keepalive(keepalive_interval: Duration) -> Duration {
    keepalive_interval.saturating_mul(2)
}

/// How long the sync serving task waits for the blocks already queued and its
/// `go_away(benign_other)` to be written before it closes a connection whose requested range it
/// cannot complete (PRR-049).
const SYNC_GO_AWAY_FLUSH_TIMEOUT: Duration = Duration::from_secs(5);

/// Spring `resp_expected_period`: a sync source that delivers nothing for this long while a
/// requested range is outstanding is given up on (PRR-048).
pub(crate) const SYNC_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// How often an inbound connection re-evaluates whether to request blocks from its peer.
const INBOUND_SYNC_TICK: Duration = Duration::from_millis(250);

/// A peer at most this many blocks ahead is assumed to be relaying them live; blocks are only
/// requested once our head has not moved for a full [`INBOUND_SYNC_PATIENCE`].
const INBOUND_SYNC_LIVE_MARGIN: u32 = 2;

/// See [`INBOUND_SYNC_LIVE_MARGIN`].
const INBOUND_SYNC_PATIENCE: Duration = Duration::from_secs(1);
/// Entry capacity of the inbound event channel. The byte budget below is what actually bounds
/// it: every queued event is charged at least `inbound_queue_bytes / DEFAULT_INBOUND_EVENT_QUEUE`
/// bytes, so the budget runs out before the channel fills and a send never has to drop.
const DEFAULT_INBOUND_EVENT_QUEUE: usize = 1024;

/// Default total bytes of inbound `signed_block` / `packed_transaction` / `vote_message` events
/// queued between all connections of one listener and the node runtime (PRR-050). Each event
/// is charged its raw frame bytes plus an estimate of its decoded size.
///
/// Effective bound: one event is never charged more than a connection's share
/// ([`DEFAULT_INBOUND_PEER_QUEUE_BYTES`]), or a single maximum-size block could never be
/// queued. A block frame built to decode as densely as possible (millions of minimal packed
/// receipts) weighs more than that share, so in the worst case about
/// `inbound_queue_bytes / inbound_peer_queue_bytes` (8 by default) such blocks are queued at
/// once, each holding its true decoded size: roughly 1.2 GB with 8 MiB frames rather than this
/// constant. That is still a fixed bound, independent of the number of peers; decoding receipts
/// lazily in the codec would bring it down to this constant.
pub const DEFAULT_INBOUND_QUEUE_BYTES: usize = 256 * 1024 * 1024;

/// Default share of [`DEFAULT_INBOUND_QUEUE_BYTES`] one connection may hold (PRR-050). When a
/// peer's share is used up the server stops reading its socket until the runtime drains its
/// events (TCP backpressure), like Spring `net_plugin` pausing reads while
/// `trx_in_progress_size` or the write queue is over its limit.
pub const DEFAULT_INBOUND_PEER_QUEUE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum concurrent `signed_block` decodes across all connections of one listener. Decoding
/// amplifies a frame several times over (each receipt and extension becomes a heap object); the
/// worst case is reserved from the byte budget first, and this additionally bounds the decodes
/// in flight independently of the number of connected peers, the way Spring's fixed
/// `net_plugin` thread pool does. Connections that have not completed a handshake never decode
/// a block: their non-control frames are rejected before decoding.
const MAX_CONCURRENT_BLOCK_DECODES: usize = 4;

/// Largest frame accepted on a connection that has not completed a handshake (PRR-050). Only
/// `handshake_message`, `go_away_message`, `time_message` and the BP peering prelude are valid
/// there. A handshake is well under 2 KiB (Spring rejects one whose `p2p_address`, `os` or
/// `agent` is longer than 384 bytes) and a prelude frame is at most
/// [`bp::MAX_BP_FRAME_BYTES`], so a larger frame is closed on its 4-byte header, before any of
/// its body is buffered.
const PRE_HANDSHAKE_MAX_FRAME_BYTES: usize = bp::MAX_BP_FRAME_BYTES;

/// Fixed per-event bookkeeping overhead charged against the inbound byte budget.
const INBOUND_EVENT_OVERHEAD_BYTES: usize = 256;

/// Inbound `vote_message` events that may be queued for the vote processor at once across all
/// connections of one listener (PRR-050). Votes are charged against this separate, byte-bounded
/// sub-budget (each vote at its real weight, about 600 bytes, so roughly 10 MiB in all), never
/// against the block budget: a connection waiting to reserve a maximum-size block from the
/// shared FIFO budget must not delay another connection's vote, or vote latency would be tied
/// to block decodes.
const INBOUND_VOTE_QUEUE_EVENTS: usize = 16_384;

/// Votes one connection may have queued against [`INBOUND_VOTE_QUEUE_EVENTS`]. One more than the
/// vote processor's own per-connection quota, so a flooding connection is closed by that quota
/// (Spring `max_votes_per_connection`) before it could ever wait here.
const INBOUND_VOTE_PEER_EVENTS: usize =
    crate::vote_processor::MAX_VOTES_PER_CONNECTION as usize + 1;

/// Most inbound `packed_transaction` events queued for the node runtime at once across all
/// connections (PRR-050): every transaction is charged at least the transaction sub-budget
/// divided by this, so the event channel always has room for them.
const INBOUND_TX_QUEUE_EVENTS: usize = 4_096;

/// Share of `inbound_queue_bytes` given to the separate transaction sub-budget (PRR-050).
const INBOUND_TX_BUDGET_DIVISOR: usize = 4;

/// Pure-Rust IPv4 / IPv6 CIDR prefix for peer gossip isolation rules (zero external crates).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// Creates a normalized CIDR range, returning `None` if `prefix_len` exceeds the address
    /// bit width (`32` for IPv4, `128` for IPv6).
    #[must_use]
    pub fn new(addr: IpAddr, prefix_len: u8) -> Option<Self> {
        match addr {
            IpAddr::V4(v4) if prefix_len <= 32 => {
                let masked = Ipv4Addr::from(u32::from(v4) & ipv4_mask(prefix_len));
                Some(Self {
                    network: IpAddr::V4(masked),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) if prefix_len <= 128 => {
                let masked = Ipv6Addr::from(u128::from(v6) & ipv6_mask(prefix_len));
                Some(Self {
                    network: IpAddr::V6(masked),
                    prefix_len,
                })
            }
            _ => None,
        }
    }

    /// Returns the normalized network address of this CIDR range.
    #[must_use]
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    /// Returns the prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` if `ip` lies inside this CIDR range (also matching IPv4-mapped IPv6
    /// addresses such as `::ffff:127.0.0.1` against IPv4 CIDRs).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                (u32::from(addr) & ipv4_mask(self.prefix_len)) == u32::from(net)
            }
            (IpAddr::V4(net), IpAddr::V6(addr)) => addr
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & ipv4_mask(self.prefix_len)) == u32::from(net)),
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                (u128::from(addr) & ipv6_mask(self.prefix_len)) == u128::from(net)
            }
            (IpAddr::V6(net), IpAddr::V4(addr)) => {
                self.prefix_len >= 96
                    && net.to_ipv4_mapped().is_some()
                    && (u128::from(addr.to_ipv6_mapped()) & ipv6_mask(self.prefix_len))
                        == u128::from(net)
            }
        }
    }
}

impl FromStr for IpCidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr_part, prefix_part) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR '{s}': expected '<ip>/<prefix_len>'"))?;
        let addr: IpAddr = addr_part
            .parse()
            .map_err(|e| format!("invalid CIDR address '{addr_part}': {e}"))?;
        let prefix_len: u8 = prefix_part
            .parse()
            .map_err(|e| format!("invalid CIDR prefix length '{prefix_part}': {e}"))?;
        Self::new(addr, prefix_len)
            .ok_or_else(|| format!("CIDR prefix length /{prefix_len} out of range for {addr}"))
    }
}

const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

fn ip_matches(configured: IpAddr, peer: IpAddr) -> bool {
    match (configured, peer) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
        (IpAddr::V6(a), IpAddr::V6(b)) => a == b,
        (IpAddr::V4(a), IpAddr::V6(b)) => b.to_ipv4_mapped() == Some(a),
        (IpAddr::V6(a), IpAddr::V4(b)) => a.to_ipv4_mapped() == Some(b),
    }
}

/// Per-peer outbound gossip policy controlling whether low-priority `packed_transaction`
/// frames (variant `8`) are broadcast to a peer.
///
/// Consensus frames (`SignedBlock` variant `7` and Savanna `VoteMessage` variant `9`) and
/// control frames (`Handshake`, `Time`, `SyncRequest` replies, `GoAway`) always flow at full
/// priority regardless of this policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerGossipPolicy {
    /// When `true`, outbound `packed_transaction` relays are never enqueued to this peer
    /// (used for `:blk` peers, BP-isolated private peers, and tx-suppressed listeners).
    pub suppress_tx_gossip: bool,
}

impl PeerGossipPolicy {
    /// Full gossip policy: blocks, Savanna votes, and packed transactions are all relayed.
    #[must_use]
    pub const fn full() -> Self {
        Self {
            suppress_tx_gossip: false,
        }
    }

    /// BP / blocks-and-votes-only isolation policy: blocks and Savanna votes flow at full
    /// speed while outbound `packed_transaction` gossip is suppressed.
    #[must_use]
    pub const fn tx_isolated() -> Self {
        Self {
            suppress_tx_gossip: true,
        }
    }

    /// Returns `true` when outbound `packed_transaction` broadcast is permitted for this peer.
    #[must_use]
    pub const fn allows_tx_gossip(&self) -> bool {
        !self.suppress_tx_gossip
    }
}

/// Snapshot of local chain LIB and head advertised in outbound P2P handshakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChainHeadInfo {
    /// Local last irreversible (final) block number.
    pub lib_block_num: u32,
    /// Local last irreversible (final) block ID.
    pub lib_block_id: Checksum256,
    /// Local head block number.
    pub head_block_num: u32,
    /// Local head block ID.
    pub head_block_id: Checksum256,
}

/// Read-only block & chain-head provider wired into [`P2pServer`] (backed by `BlockLog` +
/// reversible fork store in `node_runtime`, or [`InMemoryBlockProvider`] in tests).
pub trait BlockProvider: Send + Sync + 'static {
    /// Registers the wire time of a block for opt-in passive latency measurement.
    fn observe_block_arrival(
        &self,
        _slot: antelope_primitives::BlockSlot,
        _bytes: &[u8],
        _received_us: i64,
    ) {
    }
    /// Returns the 32-byte chain identifier served by this node.
    fn chain_id(&self) -> Checksum256;

    /// Returns the node's current LIB and head block numbers and IDs.
    fn head_info(&self) -> ChainHeadInfo;

    /// Looks up raw `fc::raw`-encoded `SignedBlock` bytes by `block_num`.
    fn get_raw_block_by_num(&self, block_num: u32) -> Option<Vec<u8>>;

    /// Looks up raw `fc::raw`-encoded `SignedBlock` bytes by `block_id`.
    fn get_raw_block_by_id(&self, block_id: &Checksum256) -> Option<Vec<u8>>;

    /// Id of the block this node holds at `block_num` on its best branch (Spring
    /// `controller::fork_block_id_for_num`), `None` when it has none. Used to tell whether a
    /// peer's block is on a fork when serving `request_message`s. The default decodes the
    /// header of [`Self::get_raw_block_by_num`]; providers that index ids override it.
    fn block_id_for_num(&self, block_num: u32) -> Option<Checksum256> {
        use antelope_primitives::FcDecode;
        let raw = self.get_raw_block_by_num(block_num)?;
        let header = antelope_primitives::BlockHeader::fc_decode(
            &mut antelope_primitives::FcReader::new(&raw),
        )
        .ok()?;
        header.block_id().ok()
    }

    /// Lowest block number this node can serve (Spring `controller::earliest_available_block_num`),
    /// advertised in the `notice_message`s answering a peer's re-handshake.
    fn earliest_available_block_num(&self) -> u32 {
        1
    }

    /// `true` when the chain already has block `id` (Spring `dispatcher.have_block`), from
    /// in-memory state only, never from disk. A `signed_block` frame carrying it is dropped
    /// before its body is decoded. The default knows nothing.
    fn knows_block_id(&self, _id: &Checksum256) -> bool {
        false
    }
}

/// Thread-safe in-memory [`BlockProvider`] useful for standalone servers and loopback P2P tests.
#[derive(Debug, Clone)]
pub struct InMemoryBlockProvider {
    chain_id: Checksum256,
    inner: Arc<RwLock<InMemoryBlockState>>,
}

#[derive(Debug, Default)]
struct InMemoryBlockState {
    head: ChainHeadInfo,
    by_num: HashMap<u32, (Checksum256, Vec<u8>)>,
    by_id: HashMap<Checksum256, u32>,
}

impl InMemoryBlockProvider {
    /// Creates an empty in-memory block provider for `chain_id`.
    #[must_use]
    pub fn new(chain_id: Checksum256) -> Self {
        Self {
            chain_id,
            inner: Arc::new(RwLock::new(InMemoryBlockState::default())),
        }
    }

    /// Inserts a raw `fc::raw`-encoded signed block and advances `head_info` if newer.
    pub fn insert_block(&self, block_num: u32, block_id: Checksum256, raw_signed_block: Vec<u8>) {
        if let Ok(mut guard) = self.inner.write() {
            guard.by_num.insert(block_num, (block_id, raw_signed_block));
            guard.by_id.insert(block_id, block_num);
            if block_num >= guard.head.head_block_num {
                guard.head.head_block_num = block_num;
                guard.head.head_block_id = block_id;
            }
        }
    }

    /// Explicitly updates the advertised LIB and head info.
    pub fn set_head_info(&self, info: ChainHeadInfo) {
        if let Ok(mut guard) = self.inner.write() {
            guard.head = info;
        }
    }
}

impl BlockProvider for InMemoryBlockProvider {
    fn chain_id(&self) -> Checksum256 {
        self.chain_id
    }

    fn head_info(&self) -> ChainHeadInfo {
        self.inner.read().map(|g| g.head).unwrap_or_default()
    }

    fn get_raw_block_by_num(&self, block_num: u32) -> Option<Vec<u8>> {
        self.inner
            .read()
            .ok()?
            .by_num
            .get(&block_num)
            .map(|(_, bytes)| bytes.clone())
    }

    fn get_raw_block_by_id(&self, block_id: &Checksum256) -> Option<Vec<u8>> {
        let guard = self.inner.read().ok()?;
        let &bn = guard.by_id.get(block_id)?;
        guard.by_num.get(&bn).map(|(_, bytes)| bytes.clone())
    }

    fn block_id_for_num(&self, block_num: u32) -> Option<Checksum256> {
        self.inner
            .read()
            .ok()?
            .by_num
            .get(&block_num)
            .map(|(id, _)| *id)
    }

    fn earliest_available_block_num(&self) -> u32 {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.by_num.keys().min().copied())
            .unwrap_or(1)
    }

    fn knows_block_id(&self, id: &Checksum256) -> bool {
        self.inner.read().is_ok_and(|g| {
            g.by_id.contains_key(id) || *id == g.head.head_block_id || *id == g.head.lib_block_id
        })
    }
}

/// Default per-peer inbound token-bucket message rate limit (`msg/s`). `0` disables the limit.
pub const DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER: u32 = 500;

/// Configuration for [`P2pServer`].
#[derive(Debug, Clone)]
pub struct P2pServerConfig {
    /// Mutual peering authentication policy on this listener.
    pub bp_auth_mode: BpMode,
    /// Local TCP socket address to bind (`127.0.0.1:0` for ephemeral test port).
    pub listen_addr: SocketAddr,
    /// Expected 32-byte Antelope chain ID.
    pub chain_id: Checksum256,
    /// Ephemeral or configured 32-byte P2P node ID.
    pub node_id: Checksum256,
    /// Advertised `p2p_address` string in outbound handshakes.
    pub p2p_address: String,
    /// Advertised user-agent string in outbound handshakes.
    pub agent: String,
    /// Maximum simultaneous connected peers (DoS guard).
    pub max_peers: usize,
    /// Maximum allowed incoming/outbound frame size in bytes (`SB-06`, default `8 MiB`).
    pub max_frame_bytes: usize,
    /// Per-operation handshake, frame-body read, and write timeout.
    pub io_timeout: Duration,
    /// Per-peer inbound token-bucket rate limit in messages per second (`0` = disabled / no cap).
    /// Solicited sync blocks are exempt; every other message counts. A handshaked peer over the
    /// limit stays connected: its transactions are dropped unexecuted, and its other messages
    /// wait for the bucket. A connection over the limit before its handshake is closed.
    pub max_messages_per_sec_per_peer: u32,
    /// Maximum blocks streamed per `sync_request_message`.
    pub max_sync_batch_blocks: u32,
    /// Per-peer high-priority outbound queue capacity for consensus and control frames
    /// (`SignedBlock`, Savanna `VoteMessage`, `Handshake`, `Time`, `SyncRequest` replies, `GoAway`).
    pub consensus_outbound_queue: usize,
    /// Per-peer consensus queue byte budget (PRR-049, default
    /// [`DEFAULT_PEER_CONSENSUS_QUEUE_BYTES`]); the real limit, `consensus_outbound_queue` is a
    /// frame-count backstop.
    pub consensus_outbound_queue_bytes: usize,
    /// Per-peer bounded low-priority outbound queue capacity for `packed_transaction` frames.
    pub tx_outbound_queue: usize,
    /// Per-peer transaction queue byte budget (PRR-049, default
    /// [`DEFAULT_PEER_TX_QUEUE_BYTES`]).
    pub tx_outbound_queue_bytes: usize,
    /// When `true`, suppresses outbound `packed_transaction` gossip for ALL peers on this
    /// listener (e.g., dedicated private BP-only peering listeners), while blocks and Savanna
    /// votes still flow at full speed.
    pub suppress_tx_gossip: bool,
    /// Remote peer IP addresses isolated from outbound `packed_transaction` gossip.
    pub tx_isolated_peers: Vec<IpAddr>,
    /// Remote peer IP CIDR ranges isolated from outbound `packed_transaction` gossip.
    pub tx_isolated_cidrs: Vec<IpCidr>,
    /// Specific remote peer `node_id`s isolated from outbound `packed_transaction` gossip.
    pub tx_isolated_node_ids: Vec<Checksum256>,
    /// Total byte budget of inbound `signed_block` events queued for the node runtime across all
    /// connections and outbound sessions (PRR-050, default [`DEFAULT_INBOUND_QUEUE_BYTES`]).
    /// Every block is charged at least `inbound_queue_bytes / 1024` bytes (256 KiB by default)
    /// so the event channel can never fill before the budget does. Votes and transactions have
    /// their own sub-budgets and never wait on this one: votes a fixed one, transactions one of
    /// `inbound_queue_bytes / 4` bytes (a transaction that does not fit is dropped and counted
    /// in `inbound_tx_dropped`). The `inbound_queued_bytes` gauge reports charged bytes.
    pub inbound_queue_bytes: usize,
    /// Per-connection share of `inbound_queue_bytes` (PRR-050, default
    /// [`DEFAULT_INBOUND_PEER_QUEUE_BYTES`]). A peer that has this many bytes of blocks queued
    /// is not read from until the runtime consumes them. The same size (capped at the
    /// transaction sub-budget) bounds the transactions one connection may have queued; past it
    /// they are dropped, never waited for.
    pub inbound_peer_queue_bytes: usize,
    /// Interval of the `time_message` keepalive pings sent to handshaked peers (Spring
    /// `p2p-keepalive-interval-ms`, default [`DEFAULT_KEEPALIVE_INTERVAL`]).
    pub keepalive_interval: Duration,
    /// A handshaked connection that sends nothing for this long is closed (PRR-048, Spring
    /// heartbeat timeout, default [`DEFAULT_IDLE_TIMEOUT`]).
    pub idle_timeout: Duration,
    /// When `true`, inbound peers that are ahead of us are used as sync sources (PRR-048): one
    /// inbound connection at a time is sent `sync_request_message`s, and another takes over if
    /// it stalls. Off by default for a bare listener; the node runtime turns it on.
    pub sync_from_inbound_peers: bool,
    /// Per-host limits on inbound connections: a cap on simultaneous connections and a
    /// cooldown after a connection is closed for misbehavior.
    pub inbound_admission: crate::p2p_admission::InboundAdmissionConfig,
}

impl P2pServerConfig {
    /// Builds a production-default [`P2pServerConfig`] bound to `listen_addr` for `chain_id`.
    #[must_use]
    pub fn for_chain(listen_addr: SocketAddr, chain_id: Checksum256) -> Self {
        let node_id = generate_ephemeral_node_id(chain_id, &listen_addr.to_string());
        let short_id = &hex::encode(node_id.as_bytes())[..7];
        Self {
            bp_auth_mode: BpMode::Off,
            listen_addr,
            chain_id,
            node_id,
            p2p_address: format!("{listen_addr} - {short_id}"),
            agent: "antelope-rust-node".to_owned(),
            max_peers: 64,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            io_timeout: Duration::from_secs(crate::config::DEFAULT_IO_TIMEOUT_SECS),
            max_messages_per_sec_per_peer: DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER,
            max_sync_batch_blocks: 500,
            consensus_outbound_queue: DEFAULT_PEER_CONSENSUS_QUEUE,
            consensus_outbound_queue_bytes: DEFAULT_PEER_CONSENSUS_QUEUE_BYTES,
            tx_outbound_queue: DEFAULT_PEER_TX_QUEUE,
            tx_outbound_queue_bytes: DEFAULT_PEER_TX_QUEUE_BYTES,
            suppress_tx_gossip: false,
            tx_isolated_peers: Vec::new(),
            tx_isolated_cidrs: Vec::new(),
            tx_isolated_node_ids: Vec::new(),
            inbound_queue_bytes: DEFAULT_INBOUND_QUEUE_BYTES,
            inbound_peer_queue_bytes: DEFAULT_INBOUND_PEER_QUEUE_BYTES,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            sync_from_inbound_peers: false,
            inbound_admission: crate::p2p_admission::InboundAdmissionConfig::default(),
        }
    }

    /// Resolves the effective [`PeerGossipPolicy`] for an inbound peer connection given its
    /// socket address, authenticated `node_id`, and handshake `p2p_address`.
    #[must_use]
    pub fn resolve_peer_gossip_policy(
        &self,
        peer_addr: SocketAddr,
        peer_node_id: Checksum256,
        peer_p2p_address: &str,
    ) -> PeerGossipPolicy {
        let peer_ip = peer_addr.ip();
        let suppress_tx_gossip = self.suppress_tx_gossip
            || peer_p2p_address.contains(":blk")
            || self
                .tx_isolated_peers
                .iter()
                .any(|&ip| ip_matches(ip, peer_ip))
            || self
                .tx_isolated_cidrs
                .iter()
                .any(|cidr| cidr.contains(peer_ip))
            || self.tx_isolated_node_ids.contains(&peer_node_id);
        PeerGossipPolicy { suppress_tx_gossip }
    }
}

/// Inbound protocol message accepted from a handshaked peer and forwarded to the node runtime.
///
/// Every event carries the [`InboundCharge`] it holds against the listener's inbound byte
/// budget (PRR-050). The budget is released when the last clone of the charge is dropped, so
/// the runtime must keep it alive until it is done with the event's payload (for blocks: until
/// the block has been applied).
///
/// Events are produced only by the listener; the enum and its variants are
/// `#[non_exhaustive]` so new variants or fields (such as `peer`, PRR-047) are not breaking.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum InboundP2pEvent {
    /// Full signed block received from a peer (variant `7`).
    #[non_exhaustive]
    SignedBlock {
        /// Remote peer socket address.
        peer_addr: SocketAddr,
        /// Exact raw `fc::raw`-encoded `SignedBlock` bytes.
        raw_signed_block: Vec<u8>,
        /// Decoded header, receipts, and block extensions.
        block: Box<SignedBlock>,
        /// Inbound byte budget held by this event.
        charge: InboundCharge,
        /// Verdict channel back to the sending connection (PRR-047): the runtime reports
        /// accepted and rejected blocks through it and can close the connection.
        peer: InboundPeerControl,
    },
    /// Raw `fc::raw`-encoded `packed_transaction` payload received from a peer (variant `8`).
    #[non_exhaustive]
    PackedTransaction {
        /// Remote peer socket address.
        peer_addr: SocketAddr,
        /// Raw `packed_transaction` bytes (after the variant `8` discriminant).
        raw_payload: Vec<u8>,
        /// Inbound byte budget held by this event.
        charge: InboundCharge,
    },
    /// Savanna finalizer `vote_message` received from a peer (variant `9`).
    #[non_exhaustive]
    Vote {
        /// Local wire time before the event queue, only for opt-in topology measurements.
        topology_received_us: Option<i64>,
        /// Remote peer socket address.
        peer_addr: SocketAddr,
        /// Decoded Savanna BLS12-381 vote message.
        vote: Box<VoteMessage>,
        /// Inbound byte budget held by this event.
        charge: InboundCharge,
        /// Close handle of the sending connection (PRR-046): an invalid vote, a finalizer key
        /// outside the policy, or too many queued votes close it, as Spring `on_voted` does.
        peer: InboundPeerControl,
    },
    /// Post-Quantum Savanna finalizer vote received from a peer (variant `14`). The node runtime
    /// drops these on arrival (see `drop_peer_pq_vote` in `node_runtime`); the event exists for
    /// embedders that run their own PQ vote aggregation on top of the listener.
    #[non_exhaustive]
    PqVote {
        /// Remote peer socket address.
        peer_addr: SocketAddr,
        /// Decoded Savanna PQ vote message.
        vote: Box<WirePqVoteMessage>,
        /// Inbound byte budget held by this event (PRR-050).
        charge: InboundCharge,
        /// Per-connection control handle for this peer (PRR-046).
        peer: InboundPeerControl,
    },
}

/// Consecutive rejected-block windows after which an inbound connection is closed (PRR-047),
/// as Spring `block_status_monitor::max_consecutive_rejected_windows_`. An accepted block
/// resets the count; a block that fails validation closes the connection at once.
pub const MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS: u32 = 13;

/// Length of one rejected-block window, as Spring `block_status_monitor::window_size_` (2 ms):
/// all rejections inside one window count once, so a burst of unusable blocks (for example the
/// tail of a fork we do not know, flushed at once) does not close the connection by itself.
pub const INBOUND_REJECTED_BLOCK_WINDOW: Duration = Duration::from_millis(2);

/// Runtime verdicts on the blocks one inbound connection sent (PRR-047).
///
/// Mirrors Spring `sync_manager::rejected_block` / `block_status_monitor`: an invalid block
/// closes the connection immediately (`closing_mode::immediately`), unusable (unlinkable)
/// blocks are counted per [`INBOUND_REJECTED_BLOCK_WINDOW`] and close it after
/// [`MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS`] consecutive rejected windows, and an accepted
/// block resets the count.
///
/// Calling [`Self::disconnect`] makes the connection close its socket without sending any
/// `go_away_message`, exactly like Spring's `rejected_block` -> `connection::close()`. The
/// reason is kept for logs and metrics only: a Spring peer that receives `go_away(unlinkable)`
/// or `go_away(validation)` never redials (`resolve_and_connect` skips every reason except
/// `no_reason`, `wrong_version`, `benign_other` and `duplicate`), so sending one would lose an
/// honest peer that is merely ahead of us or on a block we disagree on for good.
#[derive(Clone, Debug)]
pub struct InboundPeerControl {
    inner: Arc<InboundPeerControlInner>,
}

#[derive(Debug)]
struct InboundPeerControlInner {
    /// Process-unique connection id (per-connection vote accounting, PRR-046).
    id: u64,
    monitor: std::sync::Mutex<RejectedBlockMonitor>,
    close_tx: watch::Sender<Option<GoAwayReason>>,
    /// [`PeerCloseCause`] of the first close request, as `u8`.
    close_cause: AtomicU8,
    /// Highest block number the peer is known to have (handshake, notice, blocks it sent or
    /// unlinkable blocks the runtime saw from it), for inbound sync (PRR-048).
    peer_head: AtomicU32,
    /// The opposite direction: requests we serve and live blocks we send to this peer.
    serving: Arc<SyncServeShared>,
    /// Highest block number from the peer on this connection that was validated or applied
    /// (PRR-048); decoded but unvalidated blocks never raise it.
    received_hi: AtomicU32,
    /// Highest block number of the requested sync range that arrived on this connection, as
    /// read from the frame before any decode or validation. Only resets the sync stall timer,
    /// as Spring's `sync_recv_block` does on arrival; never advances the range.
    delivered_hi: AtomicU32,
    /// Wakes the connection's sync driver when `peer_head` moved (PRR-048).
    sync_notify: Notify,
    /// Resend our handshake on rejection (PRR-047) or to advertise a new sync target.
    handshake_notify: Notify,
    /// Last block of the sync range we asked this inbound connection for (`0` without one).
    /// Blocks inside it are solicited: they do not count against the per-peer message rate
    /// limit, as Spring has no such limit on a sync source.
    sync_requested_end: AtomicU32,
    /// Starts the cooldown of the host this connection came from. Set once by the listener;
    /// absent on a control built outside one.
    host_penalty: std::sync::OnceLock<crate::p2p_admission::HostPenalty>,
}

/// Why a connection was asked to close (PRR-048, PRR-049).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PeerCloseCause {
    /// Invalid or unusable blocks or votes ([`InboundPeerControl::disconnect`]).
    Misbehavior,
    /// Evicted because a configured outbound session to the same `node_id` connected
    /// (PRR-048); the connection sends `go_away(duplicate)` before closing.
    DuplicateEvicted,
    /// Its consensus queue was full when a block or vote was broadcast to it (PRR-049): it fell
    /// behind and must resync rather than silently miss consensus traffic.
    ConsensusLag,
    /// The peer asked for a block range we could not complete; the sync serving task already
    /// sent `go_away(benign_other)` after the blocks it could serve (PRR-049, Spring
    /// `enqueue_sync_block`).
    SyncUnavailable,
    /// The peer sent a malformed `request_message` (Spring `handle_message(request_message)`
    /// -> `close()`, no `go_away_message`).
    InvalidRequest,
    /// The connection was our sync source and delivered nothing of the requested range for
    /// [`SYNC_RESPONSE_TIMEOUT`] (Spring `sync_timeout` -> `close(true)`, no
    /// `go_away_message`). Closing it drops its LIB from the known peer LIB, so a peer that
    /// advertises a high LIB and never serves cannot keep this node in LIB catch-up (and
    /// suppress all vote relay) for as long as it stays connected.
    SyncTimeout,
}

impl PeerCloseCause {
    const fn to_u8(self) -> u8 {
        match self {
            Self::Misbehavior => 0,
            Self::DuplicateEvicted => 1,
            Self::ConsensusLag => 2,
            Self::SyncUnavailable => 3,
            Self::InvalidRequest => 4,
            Self::SyncTimeout => 5,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::DuplicateEvicted,
            2 => Self::ConsensusLag,
            3 => Self::SyncUnavailable,
            4 => Self::InvalidRequest,
            5 => Self::SyncTimeout,
            _ => Self::Misbehavior,
        }
    }
}

/// Spring `block_status_monitor`, plus a plain rejected-block count for logs.
#[derive(Debug)]
struct RejectedBlockMonitor {
    /// `in_accepted_state_`: no rejection since the last accepted block.
    accepted_state: bool,
    /// `window_start_`: start of the current rejected-block window.
    window_start: Instant,
    /// `events_`: consecutive rejected windows after the first one.
    windows: u32,
    /// Rejected blocks since the last accepted block (logging only).
    blocks: u32,
}

impl RejectedBlockMonitor {
    fn new() -> Self {
        Self {
            accepted_state: true,
            window_start: Instant::now(),
            windows: 0,
            blocks: 0,
        }
    }

    fn reset(&mut self) {
        self.accepted_state = true;
        self.windows = 0;
        self.blocks = 0;
    }

    /// Spring `block_status_monitor::rejected()` followed by `max_events_violated()`.
    fn rejected(&mut self, now: Instant) -> bool {
        self.blocks = self.blocks.saturating_add(1);
        if self.accepted_state {
            self.accepted_state = false;
            self.window_start = now;
            self.windows = 0;
        } else if now.saturating_duration_since(self.window_start) >= INBOUND_REJECTED_BLOCK_WINDOW
        {
            self.windows = self.windows.saturating_add(1);
            self.window_start = now;
        }
        self.windows >= MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS
    }
}

static NEXT_PEER_CONTROL_ID: AtomicU64 = AtomicU64::new(1);

impl InboundPeerControl {
    /// Creates a control and the receiver its connection watches for a close request.
    #[must_use]
    pub fn with_close_receiver() -> (Self, watch::Receiver<Option<GoAwayReason>>) {
        let (close_tx, close_rx) = watch::channel(None);
        (
            Self {
                inner: Arc::new(InboundPeerControlInner {
                    id: NEXT_PEER_CONTROL_ID.fetch_add(1, Ordering::Relaxed),
                    monitor: std::sync::Mutex::new(RejectedBlockMonitor::new()),
                    close_tx,
                    close_cause: AtomicU8::new(PeerCloseCause::Misbehavior.to_u8()),
                    peer_head: AtomicU32::new(0),
                    serving: Arc::new(SyncServeShared {
                        state: Mutex::new(SyncServeState::default()),
                        notify: Notify::new(),
                        blocks_connection: AtomicBool::new(true),
                    }),
                    received_hi: AtomicU32::new(0),
                    delivered_hi: AtomicU32::new(0),
                    sync_notify: Notify::new(),
                    handshake_notify: Notify::new(),
                    sync_requested_end: AtomicU32::new(0),
                    host_penalty: std::sync::OnceLock::new(),
                }),
            },
            close_rx,
        )
    }

    /// Process-unique id of this connection.
    #[must_use]
    pub fn id(&self) -> u64 {
        self.inner.id
    }

    fn monitor(&self) -> std::sync::MutexGuard<'_, RejectedBlockMonitor> {
        self.inner
            .monitor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records an accepted block (resets the rejected-block monitor).
    pub fn block_accepted(&self) {
        self.monitor().reset();
    }

    /// Records one rejected (unusable) block. Returns `true` when this rejection reached
    /// [`MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS`] and the connection is being closed.
    /// Otherwise the connection sends the peer our handshake again, as Spring's
    /// `sync_manager::rejected_block` does (`c->send_handshake()`), so the peer learns our head
    /// and LIB and can start syncing us from there.
    pub fn block_rejected(&self) -> bool {
        self.block_rejected_at(Instant::now())
    }

    fn block_rejected_at(&self, now: Instant) -> bool {
        let violated = self.monitor().rejected(now);
        if !violated {
            self.request_handshake();
            return false;
        }
        self.disconnect(GoAwayReason::Unlinkable)
    }

    /// Asks the connection to send our handshake again after rejection or catch-up.
    pub(crate) fn request_handshake(&self) {
        self.inner.handshake_notify.notify_one();
    }

    pub(crate) async fn handshake_requested(&self) {
        self.inner.handshake_notify.notified().await;
    }

    pub(crate) fn note_advertised_head(&self, head: u32) {
        self.inner.serving.state().advertised_head = Some(head);
    }

    /// Rejected blocks since the last accepted one.
    #[must_use]
    pub fn consecutive_rejected(&self) -> u32 {
        self.monitor().blocks
    }

    /// Consecutive rejected-block windows since the last accepted block (Spring `events()`).
    #[must_use]
    pub fn rejected_windows(&self) -> u32 {
        self.monitor().windows
    }

    /// Asks the connection to close (without a `go_away_message`, see the type docs);
    /// `reason` is recorded for logs and metrics. Returns `true` for the first request only.
    pub fn disconnect(&self, reason: GoAwayReason) -> bool {
        self.close_with(PeerCloseCause::Misbehavior, reason)
    }

    fn close_with(&self, cause: PeerCloseCause, reason: GoAwayReason) -> bool {
        let first = self.inner.close_tx.send_if_modified(|cur| {
            if cur.is_none() {
                // Stored before the receiver is woken, so it always sees the matching cause.
                self.inner
                    .close_cause
                    .store(cause.to_u8(), Ordering::Release);
                *cur = Some(reason);
                true
            } else {
                false
            }
        });
        // The strike is recorded here, by whoever reached the verdict, and not by the
        // connection task. The peer chooses when its socket closes: a task that has already
        // ended, or is ending for another reason, would let the verdict go unrecorded. It
        // does not depend on being the first close request either: a connection already
        // closing for a reason that is not the peer's fault (evicted as a duplicate, lagging)
        // can still get a verdict on what it sent before. One strike per connection is the
        // penalty handle's job.
        if matches!(
            cause,
            PeerCloseCause::Misbehavior
                | PeerCloseCause::InvalidRequest
                | PeerCloseCause::SyncTimeout
        ) && let Some(penalty) = self.inner.host_penalty.get()
        {
            penalty.penalize();
        }
        first
    }

    /// Lets a verdict on this connection start its host's cooldown. First call wins.
    pub(crate) fn set_host_penalty(&self, penalty: crate::p2p_admission::HostPenalty) {
        let _ = self.inner.host_penalty.set(penalty);
    }

    /// Evicts the connection in favour of a configured outbound session holding the same
    /// `node_id` (PRR-048): it sends `go_away(duplicate)` and closes. Returns `true` for the
    /// first close request only.
    pub(crate) fn evict_duplicate(&self) -> bool {
        self.close_with(PeerCloseCause::DuplicateEvicted, GoAwayReason::Duplicate)
    }

    /// Closes the connection because it fell behind on consensus traffic (PRR-049). Like
    /// Spring giving up on a peer whose write queue is full, no `go_away_message` is sent, so
    /// the peer reconnects and resyncs. Returns `true` for the first close request only.
    pub(crate) fn disconnect_lagging(&self) -> bool {
        self.close_with(PeerCloseCause::ConsensusLag, GoAwayReason::BenignOther)
    }

    /// Closes the connection after the sync serving task sent `go_away(benign_other)` because
    /// it could not fetch a block of the range the peer requested (PRR-049). Returns `true` for
    /// the first close request only.
    pub(crate) fn close_sync_unavailable(&self) -> bool {
        self.close_with(PeerCloseCause::SyncUnavailable, GoAwayReason::BenignOther)
    }

    /// Closes the connection, without a `go_away_message`, because the peer sent a malformed
    /// `request_message` (Spring `handle_message(request_message)` -> `close()`). Returns
    /// `true` for the first close request only.
    pub(crate) fn close_invalid_request(&self) -> bool {
        self.close_with(PeerCloseCause::InvalidRequest, GoAwayReason::FatalOther)
    }

    /// Closes the connection, without a `go_away_message`, because it was our sync source and
    /// delivered nothing of the requested range for [`SYNC_RESPONSE_TIMEOUT`] (Spring
    /// `sync_timeout` -> `close(true)`). Returns `true` for the first close request only.
    pub(crate) fn close_sync_timeout(&self) -> bool {
        self.close_with(PeerCloseCause::SyncTimeout, GoAwayReason::NoReason)
    }

    /// Why the connection was asked to close (meaningful once [`Self::is_closing`]).
    pub(crate) fn close_cause(&self) -> PeerCloseCause {
        PeerCloseCause::from_u8(self.inner.close_cause.load(Ordering::Acquire))
    }

    /// Records that the peer has at least block `block_num` (for example an unlinkable block it
    /// sent: we lack its ancestors) and wakes the connection's inbound sync driver (PRR-048).
    pub fn note_peer_ahead(&self, block_num: u32) {
        self.inner.peer_head.fetch_max(block_num, Ordering::AcqRel);
        self.inner.sync_notify.notify_one();
    }

    pub(crate) fn set_peer_head(&self, block_num: u32) {
        // A handshake supersedes previous sends, but cannot reflect a still-draining range.
        let mut state = self.inner.serving.state();
        if !state.draining {
            state.sent_through = 0;
        }
        self.inner.peer_head.store(block_num, Ordering::Release);
        drop(state);
        self.inner.sync_notify.notify_one();
    }

    /// Recheck queued broadcasts at the writer: a request or a new handshake can arrive
    /// after fanout. Only the consensus queue carries unsolicited blocks.
    pub(crate) fn allows_consensus_frame(&self, frame: &[u8]) -> bool {
        consensus_block_num(frame)
            .is_none_or(|num| self.inner.serving.state().allows_live_block(self, num))
    }

    /// Records that block `block_num` from this connection was validated: applied, or already
    /// known to the chain (PRR-048). Only such blocks count as delivered for inbound sync, so a
    /// live relay above the requested range, or a forged block, is never taken as progress.
    pub fn note_block_validated(&self, block_num: u32) {
        self.inner
            .received_hi
            .fetch_max(block_num, Ordering::AcqRel);
        self.inner.peer_head.fetch_max(block_num, Ordering::AcqRel);
        self.inner.sync_notify.notify_one();
    }

    /// Records that block `block_num` of the sync range requested from this connection arrived
    /// (not yet validated). Like Spring's `sync_recv_block`, which resets `sync_wait` when a
    /// block is received rather than applied, it keeps a source that is serving its range from
    /// being timed out while our own chain writer is busy; only validated blocks
    /// ([`Self::note_block_validated`]) advance the range.
    pub(crate) fn note_sync_block_received(&self, block_num: u32) {
        self.inner
            .delivered_hi
            .fetch_max(block_num, Ordering::AcqRel);
        self.inner.sync_notify.notify_one();
    }

    fn set_sync_requested_end(&self, end: u32) {
        self.inner.sync_requested_end.store(end, Ordering::Release);
    }

    /// `true` when `block_num` is inside the sync range we asked this connection for.
    fn is_solicited_sync_block(&self, block_num: u32) -> bool {
        block_num <= self.inner.sync_requested_end.load(Ordering::Acquire)
    }

    /// `true` once the connection was asked to close; its queued blocks need no processing.
    #[must_use]
    pub fn is_closing(&self) -> bool {
        self.inner.close_tx.borrow().is_some()
    }
}

/// Share of the inbound byte budget held by one queued [`InboundP2pEvent`] (PRR-050).
///
/// Holds permits of both the per-connection and the listener-wide budget semaphores; dropping
/// the last clone returns them, which lets a backpressured connection resume reading.
#[derive(Clone)]
pub struct InboundCharge {
    inner: Arc<InboundChargeInner>,
}

struct InboundChargeInner {
    bytes: usize,
    peer: OwnedSemaphorePermit,
    global: OwnedSemaphorePermit,
    registry: Arc<PeerRegistry>,
}

impl InboundChargeInner {
    /// Gives back everything above `bytes` (no-op if the reservation is not larger).
    fn shrink_to(&mut self, bytes: usize) {
        if bytes >= self.bytes {
            return;
        }
        let excess = self.bytes - bytes;
        drop(self.peer.split(excess));
        drop(self.global.split(excess));
        self.bytes = bytes;
        self.registry
            .inbound_queued_bytes
            .fetch_sub(excess as u64, Ordering::Relaxed);
    }

    fn into_charge(self) -> InboundCharge {
        InboundCharge {
            inner: Arc::new(self),
        }
    }
}

impl Drop for InboundChargeInner {
    fn drop(&mut self) {
        self.registry
            .inbound_queued_bytes
            .fetch_sub(self.bytes as u64, Ordering::Relaxed);
    }
}

impl InboundCharge {
    /// Bytes of the inbound budget held by this charge.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.inner.bytes
    }
}

impl std::fmt::Debug for InboundCharge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundCharge")
            .field("bytes", &self.inner.bytes)
            .finish()
    }
}

/// Node-wide inbound byte budget (PRR-050): a semaphore of `global_bytes` permits shared by
/// all connections for blocks, a per-connection share, a decode-concurrency limit for blocks,
/// and separate sub-budgets for votes and transactions. Shared through the [`PeerRegistry`] by
/// the listener's connections and the outbound sessions, so operator-configured peers are
/// bounded the same way.
///
/// Blocks are the only traffic on `global`: votes and transactions have their own sub-budgets,
/// so a vote or transaction flood can never make a block reservation wait behind it (the
/// semaphores are FIFO). Transactions never wait at all: like Spring, which drops a transaction
/// once a connection has `max-trx-in-progress-size` bytes of them in flight, a transaction that
/// does not fit its connection's share or the node-wide transaction budget is dropped (and
/// counted), so a transaction flood never stops a connection from reading its blocks and votes.
pub(crate) struct InboundBudget {
    global: Arc<Semaphore>,
    peer_bytes: usize,
    min_charge: usize,
    block_decodes: Arc<Semaphore>,
    /// Vote sub-budget ([`INBOUND_VOTE_QUEUE_EVENTS`] votes), independent of `global`.
    votes: Arc<Semaphore>,
    /// Per-connection share of `votes` ([`INBOUND_VOTE_PEER_EVENTS`] votes).
    vote_peer_bytes: usize,
    /// Transaction sub-budget (`inbound_queue_bytes / 4`), independent of `global`.
    txs: Arc<Semaphore>,
    /// Per-connection share of `txs`.
    tx_peer_bytes: usize,
    /// Least charge of one transaction (at most [`INBOUND_TX_QUEUE_EVENTS`] fit in `txs`).
    tx_min_charge: usize,
}

impl InboundBudget {
    fn new(config: &P2pServerConfig) -> Self {
        Self::with_limits(config.inbound_queue_bytes, config.inbound_peer_queue_bytes)
    }

    /// Budget with the production defaults, for outbound sessions of a node without a listener.
    fn defaults() -> Self {
        Self::with_limits(
            DEFAULT_INBOUND_QUEUE_BYTES,
            DEFAULT_INBOUND_PEER_QUEUE_BYTES,
        )
    }

    fn with_limits(inbound_queue_bytes: usize, inbound_peer_queue_bytes: usize) -> Self {
        // Permit counts are acquired as `u32`; keep every share representable.
        let peer_bytes = inbound_peer_queue_bytes.clamp(1, u32::MAX as usize);
        let global_bytes = inbound_queue_bytes
            .max(peer_bytes)
            .min(Semaphore::MAX_PERMITS);
        // Charging every event at least `global / channel capacity` keeps the number of queued
        // events below the channel capacity, so the bounded channel never has to drop.
        let min_charge = global_bytes
            .div_ceil(DEFAULT_INBOUND_EVENT_QUEUE)
            .clamp(1, peer_bytes);
        let tx_bytes = (inbound_queue_bytes / INBOUND_TX_BUDGET_DIVISOR).clamp(1, global_bytes);
        let tx_peer_bytes = peer_bytes.min(tx_bytes);
        let tx_min_charge = tx_bytes
            .div_ceil(INBOUND_TX_QUEUE_EVENTS)
            .clamp(1, tx_peer_bytes);
        Self {
            global: Arc::new(Semaphore::new(global_bytes)),
            peer_bytes,
            min_charge,
            block_decodes: Arc::new(Semaphore::new(MAX_CONCURRENT_BLOCK_DECODES)),
            votes: Arc::new(Semaphore::new(
                INBOUND_VOTE_QUEUE_EVENTS.saturating_mul(vote_event_weight()),
            )),
            vote_peer_bytes: INBOUND_VOTE_PEER_EVENTS.saturating_mul(vote_event_weight()),
            txs: Arc::new(Semaphore::new(tx_bytes)),
            tx_peer_bytes,
            tx_min_charge,
        }
    }

    /// A new connection's share of the transaction sub-budget.
    fn new_tx_share(&self) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(self.tx_peer_bytes))
    }

    /// A new connection's share of the block budget.
    fn new_peer_share(&self) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(self.peer_bytes))
    }

    /// A new connection's share of the vote sub-budget.
    fn new_vote_share(&self) -> Arc<Semaphore> {
        Arc::new(Semaphore::new(self.vote_peer_bytes))
    }

    /// Clamps an event weight into `[min_charge, peer_bytes]` so no single event can exceed a
    /// connection's whole share (which would deadlock it).
    fn charge_for(&self, weight: usize) -> usize {
        weight.max(self.min_charge).min(self.peer_bytes)
    }
}

/// Upper bound of [`signed_block_event_weight`] for any block of `frame_len` wire bytes, known
/// before decoding (PRR-050). The densest decode is a body of minimal packed-transaction
/// receipts (11 wire bytes each, one receipt plus one boxed `PackedTransaction` in memory);
/// extension counts are capped by the codec and signatures are larger on the wire than in memory.
fn signed_block_event_weight_bound(frame_len: usize) -> usize {
    const MIN_PACKED_RECEIPT_WIRE_BYTES: usize = 11;
    let per_receipt = std::mem::size_of::<antelope_primitives::TransactionReceipt>()
        + std::mem::size_of::<antelope_primitives::PackedTransaction>();
    let objects = (frame_len / MIN_PACKED_RECEIPT_WIRE_BYTES + 1)
        .saturating_mul(per_receipt)
        .saturating_add(
            (crate::p2p::MAX_P2P_HEADER_EXTENSIONS + crate::p2p::MAX_P2P_BLOCK_EXTENSIONS)
                .saturating_mul(std::mem::size_of::<antelope_primitives::Extension>()),
        )
        .saturating_add(std::mem::size_of::<SignedBlock>());
    frame_len
        .saturating_mul(3)
        .saturating_add(objects)
        .saturating_add(INBOUND_EVENT_OVERHEAD_BYTES)
}

/// Weight charged for a queued `signed_block` event: the raw payload kept in the event, the
/// relay copy the runtime makes of it, and the decoded block (PRR-050).
fn signed_block_event_weight(frame_len: usize, block: &SignedBlock) -> usize {
    frame_len
        .saturating_mul(2)
        .saturating_add(decoded_signed_block_weight(frame_len, block))
        .saturating_add(INBOUND_EVENT_OVERHEAD_BYTES)
}

/// Weight charged for a queued `packed_transaction` event: the raw payload, the relay copy, and
/// the `PackedTransaction` the runtime decodes from it (PRR-050).
fn packed_transaction_event_weight(frame_len: usize) -> usize {
    frame_len
        .saturating_mul(3)
        .saturating_add(INBOUND_EVENT_OVERHEAD_BYTES)
}

/// Weight charged for a queued `vote_message` event (PRR-050).
fn vote_event_weight() -> usize {
    std::mem::size_of::<VoteMessage>().saturating_add(INBOUND_EVENT_OVERHEAD_BYTES)
}

/// Weight charged for a queued post-quantum vote event (variant `14`) of `frame_len` wire
/// bytes (PRR-046, PRR-050). Unlike a classical vote its size varies: the signature is up to
/// 32 KiB. Charged at a classical vote's fixed weight, as it used to be, a connection's vote
/// share (2,501 votes) could hold about 80 MiB of them and the node-wide vote budget about
/// 512 MiB, against the 1.4 MiB and 9.5 MiB those budgets are meant to be. Never less than a
/// classical vote, so the number of queued vote events stays bounded as before.
fn pq_vote_event_weight(frame_len: usize) -> usize {
    frame_len
        .saturating_add(INBOUND_EVENT_OVERHEAD_BYTES)
        .max(vote_event_weight())
}

/// Takes `bytes` permits from `sem`, waiting when they are not immediately available. The first
/// wait of a reservation is counted in `inbound_backpressure_waits` as it starts, so a stalled
/// connection is visible while it is stalled. Returns `None` only if the semaphore was closed.
async fn take_budget_permits(
    sem: &Arc<Semaphore>,
    bytes: usize,
    registry: &PeerRegistry,
    waited: &mut bool,
) -> Option<OwnedSemaphorePermit> {
    let n = u32::try_from(bytes).ok()?;
    match Arc::clone(sem).try_acquire_many_owned(n) {
        Ok(permit) => Some(permit),
        Err(TryAcquireError::Closed) => None,
        Err(TryAcquireError::NoPermits) => {
            if !*waited {
                *waited = true;
                registry
                    .inbound_backpressure_waits
                    .fetch_add(1, Ordering::Relaxed);
            }
            Arc::clone(sem).acquire_many_owned(n).await.ok()
        }
    }
}

/// Reserves `weight` bytes (clamped by [`InboundBudget::charge_for`]) from the connection's own
/// share first and then from the listener-wide budget. While this waits the connection reads
/// nothing more from its socket, which is the backpressure PRR-050 asks for. The connection
/// holds no partial reservation of the shared budget while waiting on its own share, and every
/// granted global permit belongs to a complete event the runtime drains, so this cannot
/// deadlock.
///
/// Returns the not yet shared reservation, so a `signed_block` can reserve an upper bound
/// before decoding and give back the excess afterwards.
async fn reserve_inbound_bytes(
    budget: &InboundBudget,
    peer_share: &Arc<Semaphore>,
    registry: &Arc<PeerRegistry>,
    weight: usize,
) -> Option<InboundChargeInner> {
    let bytes = budget.charge_for(weight);
    let mut waited = false;
    let peer = take_budget_permits(peer_share, bytes, registry, &mut waited).await?;
    let global = take_budget_permits(&budget.global, bytes, registry, &mut waited).await?;
    let now = registry
        .inbound_queued_bytes
        .fetch_add(bytes as u64, Ordering::Relaxed)
        .saturating_add(bytes as u64);
    registry
        .inbound_queued_bytes_peak
        .fetch_max(now, Ordering::Relaxed);
    Some(InboundChargeInner {
        bytes,
        peer,
        global,
        registry: Arc::clone(registry),
    })
}

/// Reserves one vote's weight from the vote sub-budget (PRR-050): the connection's vote share
/// first, then the node-wide vote budget. Votes never wait behind a block reservation queued
/// on the block budget, so their latency is not tied to block decodes; they stay byte-bounded.
async fn reserve_vote_charge(
    budget: &InboundBudget,
    vote_share: &Arc<Semaphore>,
    registry: &Arc<PeerRegistry>,
    weight: usize,
) -> Option<InboundCharge> {
    // Never more than a connection's whole vote share, which would wait forever.
    let bytes = weight.min(budget.vote_peer_bytes);
    let mut waited = false;
    let peer = take_budget_permits(vote_share, bytes, registry, &mut waited).await?;
    let global = take_budget_permits(&budget.votes, bytes, registry, &mut waited).await?;
    let now = registry
        .inbound_queued_bytes
        .fetch_add(bytes as u64, Ordering::Relaxed)
        .saturating_add(bytes as u64);
    registry
        .inbound_queued_bytes_peak
        .fetch_max(now, Ordering::Relaxed);
    Some(
        InboundChargeInner {
            bytes,
            peer,
            global,
            registry: Arc::clone(registry),
        }
        .into_charge(),
    )
}

/// Reserves a `packed_transaction` event's weight from the transaction sub-budget (PRR-050):
/// the connection's transaction share first, then the node-wide transaction budget. Never
/// waits: when either is used up the transaction is dropped (`None`, counted in
/// `inbound_tx_dropped`), as Spring drops transactions above `max-trx-in-progress-size`, so
/// a transaction flood neither delays blocks on the shared block budget nor stops the
/// connection from reading the blocks and votes behind it.
fn try_reserve_tx_charge(
    budget: &InboundBudget,
    tx_share: &Arc<Semaphore>,
    registry: &Arc<PeerRegistry>,
    frame_len: usize,
) -> Option<InboundCharge> {
    let bytes = packed_transaction_event_weight(frame_len)
        .max(budget.tx_min_charge)
        .min(budget.tx_peer_bytes);
    let reserved = u32::try_from(bytes).ok().and_then(|n| {
        let peer = Arc::clone(tx_share).try_acquire_many_owned(n).ok()?;
        let global = Arc::clone(&budget.txs).try_acquire_many_owned(n).ok()?;
        Some((peer, global))
    });
    let Some((peer, global)) = reserved else {
        registry.inbound_tx_dropped.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let now = registry
        .inbound_queued_bytes
        .fetch_add(bytes as u64, Ordering::Relaxed)
        .saturating_add(bytes as u64);
    registry
        .inbound_queued_bytes_peak
        .fetch_max(now, Ordering::Relaxed);
    Some(
        InboundChargeInner {
            bytes,
            peer,
            global,
            registry: Arc::clone(registry),
        }
        .into_charge(),
    )
}

/// The inbound budget of one outbound session (PRR-050): `signed_block` frames from an
/// operator-configured peer get the same byte reservation and decode-slot discipline as frames
/// from a listener connection, against the same node-wide budget.
pub(crate) struct SessionInboundBudget {
    budget: Arc<InboundBudget>,
    peer_share: Arc<Semaphore>,
    tx_share: Arc<Semaphore>,
    registry: Arc<PeerRegistry>,
}

/// A `signed_block` frame admitted for decoding: its worst-case weight is reserved and it holds
/// one of the [`MAX_CONCURRENT_BLOCK_DECODES`] decode slots until [`Self::decoded`].
pub(crate) struct BlockDecodeAdmission {
    reservation: InboundChargeInner,
    slot: OwnedSemaphorePermit,
    budget: Arc<InboundBudget>,
}

impl SessionInboundBudget {
    pub(crate) fn new(registry: &Arc<PeerRegistry>) -> Self {
        let budget = registry.inbound_budget();
        Self {
            peer_share: budget.new_peer_share(),
            tx_share: budget.new_tx_share(),
            budget,
            registry: Arc::clone(registry),
        }
    }

    /// Reserves a `packed_transaction` frame of `frame_len` bytes against this session's share
    /// of the transaction sub-budget, or `None` (counted) when it is used up: the transaction
    /// is dropped, never waited for, as on listener connections.
    pub(crate) fn try_reserve_tx(&self, frame_len: usize) -> Option<InboundCharge> {
        try_reserve_tx_charge(&self.budget, &self.tx_share, &self.registry, frame_len)
    }

    /// Reserves the worst-case decoded weight of a `signed_block` frame of `frame_len` bytes
    /// from this session's share and the node-wide budget, then takes a decode slot, waiting
    /// for both (the caller reads nothing more from the socket meanwhile: backpressure).
    /// `None` only if a semaphore was closed.
    pub(crate) async fn admit_block_decode(
        &self,
        frame_len: usize,
    ) -> Option<BlockDecodeAdmission> {
        let reservation = reserve_inbound_bytes(
            &self.budget,
            &self.peer_share,
            &self.registry,
            signed_block_event_weight_bound(frame_len),
        )
        .await?;
        let slot = Arc::clone(&self.budget.block_decodes)
            .acquire_owned()
            .await
            .ok()?;
        self.registry.record_outbound_block_decode();
        Some(BlockDecodeAdmission {
            reservation,
            slot,
            budget: Arc::clone(&self.budget),
        })
    }
}

impl BlockDecodeAdmission {
    /// Releases the decode slot and shrinks the reservation to the decoded block's real weight;
    /// the returned charge must be held until the block has been applied.
    pub(crate) fn decoded(self, frame_len: usize, block: &SignedBlock) -> InboundCharge {
        let Self {
            mut reservation,
            slot,
            budget,
        } = self;
        drop(slot);
        reservation.shrink_to(budget.charge_for(signed_block_event_weight(frame_len, block)));
        reservation.into_charge()
    }
}

/// Awaits `fut` unless the server shuts down or the connection's writer task exits first.
async fn until_connection_closed<F: std::future::Future>(
    fut: F,
    shutdown_rx: &mut watch::Receiver<bool>,
    consensus_tx: &PeerQueue,
) -> Option<F::Output> {
    tokio::pin!(fut);
    loop {
        tokio::select! {
            out = &mut fut => return Some(out),
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return None;
                }
            }
            () = consensus_tx.closed() => return None,
        }
    }
}

/// Estimated heap footprint of a decoded P2P `signed_block` of `frame_len` wire bytes: the
/// struct itself, one heap object per receipt / boxed packed transaction / signature /
/// extension, and the variable-length payload bytes (bounded by the frame length). A frame of
/// tiny receipts decodes to many times its wire size, which is what PRR-050 charges for.
fn decoded_signed_block_weight(frame_len: usize, block: &SignedBlock) -> usize {
    use antelope_primitives::{
        Extension, PackedTransaction, TransactionReceipt, TransactionReceiptTrx,
    };
    let mut objects = std::mem::size_of::<SignedBlock>().saturating_add(
        block
            .header
            .header
            .header_extensions
            .len()
            .saturating_add(block.block_extensions.len())
            .saturating_mul(std::mem::size_of::<Extension>()),
    );
    if let Some(txs) = block.transactions.as_ref() {
        objects = objects.saturating_add(
            txs.len()
                .saturating_mul(std::mem::size_of::<TransactionReceipt>()),
        );
        for receipt in txs {
            if let TransactionReceiptTrx::Packed(p) = &receipt.trx {
                objects = objects
                    .saturating_add(std::mem::size_of::<PackedTransaction>())
                    .saturating_add(
                        p.signatures
                            .len()
                            .saturating_mul(std::mem::size_of::<WireSignature>()),
                    );
            }
        }
    }
    objects.saturating_add(frame_len)
}

/// Runtime hardening counters exposed by [`PeerRegistry`] and [`P2pServerHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct P2pServerStats {
    /// Total duplicate `node_id` registrations rejected (inbound `GoAway(Duplicate)` + outbound dedup).
    pub duplicate_rejections: u64,
    /// Inbound connections evicted because a configured outbound session to the same `node_id`
    /// connected (PRR-048).
    pub duplicate_evictions: u64,
    /// Connections closed because their consensus queue was full when a block or vote was
    /// broadcast: they fell behind and must resync (PRR-049).
    pub consensus_lag_disconnects: u64,
    /// Handshaked connections closed after sending nothing for the idle timeout (PRR-048).
    pub idle_timeouts: u64,
    /// `sync_request_message`s sent to inbound peers that are ahead of us (PRR-048).
    pub inbound_sync_requests: u64,
    /// Inbound sync sources given up on after delivering nothing for the sync response
    /// timeout (PRR-048). Like Spring's `sync_timeout`, the connection is closed (without a
    /// `go_away_message`), so its LIB no longer keeps this node in LIB catch-up.
    pub inbound_sync_stalls: u64,
    /// Outbound sessions closed because the peer delivered no block of the requested sync range
    /// for the sync response timeout (Spring `sync_timeout` -> `close(true)`).
    pub outbound_sync_stalls: u64,
    /// Handshakes rejected as invalid (Spring `connection::is_valid`): a `fork_db_root_num`
    /// above `fork_db_head_num`. The connection is closed after `go_away(fatal_other)` and the
    /// advertised LIB is never recorded.
    pub invalid_handshakes_rejected: u64,
    /// Total low-priority `packed_transaction` broadcast frames dropped due to saturated tx queues.
    pub tx_frames_dropped: u64,
    /// Total high-priority consensus broadcast frames dropped due to saturated consensus queues.
    pub consensus_frames_dropped: u64,
    /// Total `packed_transaction` broadcast deliveries suppressed by peer [`PeerGossipPolicy`].
    pub tx_suppressed_skips: u64,
    /// Bytes of inbound events currently queued for the node runtime (gauge, PRR-050).
    pub inbound_queued_bytes: u64,
    /// Highest `inbound_queued_bytes` observed since startup (PRR-050).
    pub inbound_queued_bytes_peak: u64,
    /// Times a connection stopped reading because its share or the listener-wide inbound byte
    /// budget was used up (backpressure instead of dropping, PRR-050).
    pub inbound_backpressure_waits: u64,
    /// Bytes of out-of-order blocks currently buffered by outbound sync sessions (gauge, PRR-051).
    pub outbound_pending_bytes: u64,
    /// Highest `outbound_pending_bytes` observed since startup (PRR-051).
    pub outbound_pending_bytes_peak: u64,
    /// Out-of-order blocks an outbound session refused to buffer (outside the sync window or over
    /// the byte budget, PRR-051).
    pub outbound_pending_dropped_blocks: u64,
    /// Blocks an outbound session received at or below LIB and ignored as stale, never counted
    /// against the peer (Spring "received block less than froot", PRR-051).
    pub outbound_stale_blocks_ignored: u64,
    /// Peers disconnected for sending invalid blocks or too many unusable blocks (PRR-051).
    pub peers_disconnected_misbehavior: u64,
    /// Inbound frames other than `handshake` / `go_away` / `time` received before a valid
    /// handshake; each is rejected with `go_away(authentication)` without being decoded
    /// (PRR-050).
    pub unauthenticated_frames_rejected: u64,
    /// Inbound connections refused at accept time because their host already held the
    /// per-host maximum.
    pub inbound_refused_host_limit: u64,
    /// Inbound connections refused at accept time because their host was recently closed for
    /// misbehavior.
    pub inbound_refused_cooldown: u64,
    /// Private handshakes refused because the budget for handshakes that have not
    /// authenticated yet was used up, by their host or by all hosts together.
    pub bp_preauth_refused: u64,
    /// Gossiped transactions from inbound peers dropped without being executed because their
    /// host, or the hosts with no queued transaction together, had used up the budget for
    /// transactions that are not queued.
    pub inbound_trx_dropped_failure_budget: u64,
    /// Transactions from handshaked inbound peers dropped unexecuted because the peer was over
    /// `max_messages_per_sec_per_peer`. The peer stays connected.
    pub inbound_trx_dropped_rate_limit: u64,
    /// Messages other than transactions from handshaked inbound peers that waited for the
    /// per-peer rate limit before being handled. The peer is not read from while one waits.
    pub inbound_rate_limit_waits: u64,
    /// Inbound `signed_block` frames decoded by the listener. Every such decode runs only after
    /// the handshake, under a byte reservation and a listener-wide decode slot (PRR-050).
    pub inbound_block_decodes: u64,
    /// Peer blocks skipped without any signature pre-recovery because the block was already
    /// accepted or another copy of it was being processed (PRR-047).
    pub peer_blocks_duplicate_skipped: u64,
    /// Inbound peer blocks dropped without pre-recovery because their `previous` block is
    /// unknown (PRR-047).
    pub peer_blocks_unlinkable_dropped: u64,
    /// Peer blocks rejected by the header pre-check (wrong scheduled producer or producer
    /// signature) before any transaction signature recovery (PRR-047).
    pub peer_blocks_header_rejected: u64,
    /// Peer Savanna votes verified as valid off the chain writer and relayed (PRR-046).
    pub votes_verified: u64,
    /// Peer Savanna votes dropped without verification because their block is at or below LIB
    /// (PRR-046).
    pub votes_dropped_below_lib: u64,
    /// Peer Savanna votes dropped without verification because their block is too far above our
    /// head (PRR-046).
    pub votes_dropped_far_ahead: u64,
    /// Peer Savanna votes rejected for a bad signature or a finalizer key outside the block's
    /// policies; each closes its connection (PRR-046).
    pub votes_rejected_invalid: u64,
    /// Connections closed for exceeding the per-connection vote quota (PRR-046).
    pub votes_max_exceeded: u64,
    /// Early votes (block not known yet) dropped: expired, below LIB, evicted from the buffer, or
    /// belonging to a closed connection (PRR-046).
    pub votes_early_dropped: u64,
    /// Peer votes waiting for a verification thread (gauge, PRR-046).
    pub vote_verify_queue: u64,
    /// Peer votes waiting for their block (gauge, PRR-046).
    pub votes_early_buffered: u64,
    /// Vote verification threads (gauge, Spring `vote-threads`; `0` = peer votes are not
    /// accepted or relayed, PRR-046).
    pub vote_threads: u64,
    /// Verified peer votes and own votes not relayed because this node is catching up to a
    /// peer's LIB (Spring `bcast_vote_message` while `syncing_from_peer()`, PRR-046).
    pub votes_relay_suppressed_syncing: u64,
    /// Peer votes dropped on arrival because vote processing is disabled (`vote-threads = 0`).
    pub votes_dropped_disabled: u64,
    /// Peer post-quantum Savanna votes (variant `14`) dropped on arrival: the node does not
    /// verify or aggregate peer PQ votes, so they never reach the chain writer (PRR-046).
    pub pq_votes_dropped: u64,
    /// Peer blocks whose receipts did not hash to the header `transaction_mroot`: no signature
    /// was pre-recovered for them (PRR-047).
    pub prerecover_block_mroot_mismatch_skips: u64,
    /// Peer blocks that passed the header checks but failed execution: counted in the sending connection's rejected-block window instead of closing it at once (PRR-051).
    pub peer_blocks_execution_rejected: u64,
    /// `signed_block` frames decoded by outbound sessions, each under the same byte reservation and decode slot as inbound ones (PRR-050).
    pub outbound_block_decodes: u64,
    /// Received `signed_block` frames whose wire bytes used non-canonical encodings; the block is stored and relayed re-packed in canonical form, as Spring does.
    pub noncanonical_block_frames: u64,
    /// Inbound `packed_transaction` frames dropped because their connection's share or the
    /// node-wide transaction sub-budget was used up (PRR-050; Spring drops transactions above
    /// `max-trx-in-progress-size`).
    pub inbound_tx_dropped: u64,
}

struct PeerEntry {
    peer_addr: SocketAddr,
    node_id: Checksum256,
    consensus_tx: PeerQueue,
    tx_out_tx: PeerQueue,
    policy: PeerGossipPolicy,
    /// `true` for a connection accepted by the listener, `false` for an outbound session.
    inbound: bool,
    /// `false` while the peer's latest handshake `p2p_address` marks the connection
    /// transaction-only (`:trx`). Blocks and votes go to block connections only, as Spring's
    /// `bcast_block` / `bcast_vote_msg` use `for_each_block_connection`.
    blocks_connection: bool,
    /// Close handle: a peer whose consensus queue is full is disconnected (PRR-049).
    control: Option<InboundPeerControl>,
}

/// One connection's claim on a remote `node_id` (PRR-048).
struct NodeClaim {
    authenticated_producer: Option<antelope_primitives::Name>,
    node_id: Checksum256,
    /// `true` for an outbound session to a configured peer address.
    outbound: bool,
    /// Close handle of an inbound claim, used to evict it.
    control: Option<InboundPeerControl>,
}

#[derive(Default)]
struct PeerRegistryState {
    /// Gossip queues of handshaked connections, inbound and outbound, by connection id.
    peers: HashMap<u64, PeerEntry>,
    /// Connections holding each remote `node_id`. Normally one; two when Spring's duplicate
    /// tie-break keeps both directions of a two-way peering (PRR-048).
    holders: HashMap<Checksum256, Vec<u64>>,
    /// `node_id` claim of each connection id.
    claims: HashMap<u64, NodeClaim>,
}

impl PeerRegistryState {
    fn inbound_peer_count(&self) -> usize {
        self.peers.values().filter(|entry| entry.inbound).count()
    }

    /// Remote `node_id`s of the connections a broadcast excludes (`exclude_addr` matches
    /// inbound connections, `exclude_id` any connection id). Gossip skips every connection to
    /// these nodes, not only the one the frame came from (PRR-048): under Spring's duplicate
    /// tie-break one node can hold an inbound connection and our outbound session at once, and
    /// a frame it sent on one must not be echoed back to it on the other.
    fn excluded_node_ids(
        &self,
        exclude_addr: Option<SocketAddr>,
        exclude_id: Option<u64>,
    ) -> Vec<Checksum256> {
        let mut nodes = Vec::new();
        if let Some(id) = exclude_id
            && let Some(claim) = self.claims.get(&id)
        {
            nodes.push(claim.node_id);
        }
        if let Some(addr) = exclude_addr {
            for entry in self.peers.values() {
                if entry.inbound && entry.peer_addr == addr && !nodes.contains(&entry.node_id) {
                    nodes.push(entry.node_id);
                }
            }
        }
        nodes
    }

    /// `true` when a broadcast excluding `exclude_addr` / `exclude_id` (whose nodes are
    /// `excluded_nodes`, see [`Self::excluded_node_ids`]) skips connection `id`.
    fn is_excluded(
        id: u64,
        entry: &PeerEntry,
        exclude_addr: Option<SocketAddr>,
        exclude_id: Option<u64>,
        excluded_nodes: &[Checksum256],
    ) -> bool {
        exclude_id == Some(id)
            || (entry.inbound && exclude_addr == Some(entry.peer_addr))
            || excluded_nodes.contains(&entry.node_id)
    }

    fn add_claim(
        &mut self,
        id: u64,
        node_id: Checksum256,
        outbound: bool,
        control: Option<InboundPeerControl>,
    ) {
        self.holders.entry(node_id).or_default().push(id);
        self.claims.insert(
            id,
            NodeClaim {
                authenticated_producer: None,
                node_id,
                outbound,
                control,
            },
        );
    }

    fn release_claim(&mut self, id: u64) -> Option<NodeClaim> {
        let claim = self.claims.remove(&id)?;
        if let Some(ids) = self.holders.get_mut(&claim.node_id) {
            ids.retain(|&held| held != id);
            if ids.is_empty() {
                self.holders.remove(&claim.node_id);
            }
        }
        Some(claim)
    }

    /// Decides whether connection `id` may hold `node_id` (PRR-048). Returns the inbound
    /// connections to evict, or `None` when the claim is a duplicate.
    ///
    /// - A configured outbound session is never blocked by inbound claims, which are
    ///   unauthenticated (anyone can handshake with any `node_id`). As in Spring's tie-break,
    ///   when our `node_id` is lower than the peer's the inbound holder is kept next to it (so a
    ///   two-way peering does not drop and redial its honest inbound half on every outbound
    ///   reconnect); otherwise, or when our `node_id` is unknown, the inbound holders are
    ///   evicted. A second outbound session to the same node is a duplicate.
    /// - An inbound claim on a `node_id` another inbound connection holds is a duplicate (a
    ///   reconnect race or a squatter), even when our `node_id` is lower, where Spring would
    ///   keep both. This is deliberately stricter than Spring so that one unauthenticated
    ///   `node_id` cannot fan out into many connections; the post-handshake idle timeout bounds
    ///   how long a dead holder can block a legitimate reconnect.
    /// - An inbound claim on a `node_id` held only by our outbound session follows Spring's
    ///   tie-break (`net_plugin.cpp` `handle_message(handshake_message)`, `is_duplicate`):
    ///   when our `node_id` is lower than the peer's both connections are kept, otherwise the
    ///   new one is the duplicate. Both sides of a two-way peering therefore agree on which
    ///   connection to drop and never close both.
    fn check_claim(
        &self,
        id: u64,
        node_id: Checksum256,
        outbound: bool,
        local_node_id: Option<Checksum256>,
    ) -> Option<Vec<u64>> {
        let Some(ids) = self.holders.get(&node_id) else {
            return Some(Vec::new());
        };
        let others: Vec<u64> = ids.iter().copied().filter(|&held| held != id).collect();
        if others.is_empty() {
            return Some(Vec::new());
        }
        let held_outbound = others
            .iter()
            .any(|held| self.claims.get(held).is_some_and(|claim| claim.outbound));
        if outbound {
            return if held_outbound {
                None
            } else if local_node_id.is_some_and(|local| local < node_id) {
                Some(Vec::new())
            } else {
                Some(others)
            };
        }
        if held_outbound && others.len() == 1 && local_node_id.is_some_and(|local| local < node_id)
        {
            return Some(Vec::new());
        }
        None
    }
}

/// RAII reservation keeping an outbound peer's `node_id` registered in [`PeerRegistry`] for the
/// lifetime of the outbound session, automatically unregistering on drop.
#[derive(Debug)]
pub struct OutboundPeerGuard {
    registry: Arc<PeerRegistry>,
    token: u64,
    node_id: Checksum256,
}

impl OutboundPeerGuard {
    /// Returns the remote peer `node_id` held by this reservation.
    #[must_use]
    pub const fn node_id(&self) -> Checksum256 {
        self.node_id
    }

    /// Registry id of the session: gossip broadcasts exclude it to avoid echoing a peer's own
    /// frames back to it.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn token(&self) -> u64 {
        self.token
    }

    /// Attaches the session's per-peer queues so registry broadcasts reach it (PRR-049).
    /// `blocks_connection` is `false` when the peer's handshake marked the connection
    /// transaction-only (`:trx`): it then gets no blocks or votes, as in Spring.
    pub(crate) fn attach_queues(
        &self,
        peer_addr: SocketAddr,
        consensus_tx: PeerQueue,
        tx_out_tx: PeerQueue,
        policy: PeerGossipPolicy,
        control: InboundPeerControl,
        blocks_connection: bool,
    ) {
        self.registry.attach_peer(
            self.token,
            PeerEntry {
                peer_addr,
                node_id: self.node_id,
                consensus_tx,
                tx_out_tx,
                policy,
                inbound: false,
                blocks_connection,
                control: Some(control),
            },
        );
    }

    /// Moves the reservation to `node_id` after the peer re-handshaked with a different one.
    /// Returns `false` (keeping the old `node_id`) when `node_id` is a duplicate.
    pub(crate) fn rebind(&mut self, node_id: Checksum256) -> bool {
        if node_id == self.node_id {
            return true;
        }
        let local = self.registry.local_node_id();
        if self
            .registry
            .claim_node(self.token, node_id, true, local, None)
        {
            self.node_id = node_id;
            true
        } else {
            false
        }
    }
}

impl Drop for OutboundPeerGuard {
    fn drop(&mut self) {
        self.registry.unregister_outbound_node_id(self.token);
    }
}

/// Shared active-peer registry tracking connected peer `node_id`s across inbound [`P2pServer`]
/// connections and outbound P2P client sessions to resolve duplicate connections (PRR-048), and
/// holding every handshaked connection's priority-separated gossip queues (PRR-049).
pub struct PeerRegistry {
    bp_transport: std::sync::OnceLock<Arc<dyn BpTransport>>,
    topology: std::sync::OnceLock<Arc<dyn TopologyTransport>>,
    next_id: AtomicU64,
    active_count: AtomicUsize,
    duplicate_rejections: AtomicU64,
    duplicate_evictions: AtomicU64,
    consensus_lag_disconnects: AtomicU64,
    idle_timeouts: AtomicU64,
    inbound_sync_requests: AtomicU64,
    inbound_sync_stalls: AtomicU64,
    outbound_sync_stalls: AtomicU64,
    invalid_handshakes_rejected: AtomicU64,
    tx_frames_dropped: AtomicU64,
    consensus_frames_dropped: AtomicU64,
    tx_suppressed_skips: AtomicU64,
    inbound_queued_bytes: AtomicU64,
    inbound_queued_bytes_peak: AtomicU64,
    inbound_backpressure_waits: AtomicU64,
    outbound_pending_bytes: AtomicU64,
    outbound_pending_bytes_peak: AtomicU64,
    outbound_pending_dropped_blocks: AtomicU64,
    outbound_stale_blocks_ignored: AtomicU64,
    peers_disconnected_misbehavior: AtomicU64,
    unauthenticated_frames_rejected: AtomicU64,
    inbound_refused_host_limit: AtomicU64,
    inbound_refused_cooldown: AtomicU64,
    bp_preauth_refused: AtomicU64,
    /// Shared by every listener and the outbound sessions: any of them can learn that a
    /// host authenticated.
    bp_known_hosts: Arc<bp::KnownHosts>,
    inbound_trx_dropped_failure_budget: AtomicU64,
    inbound_trx_dropped_rate_limit: AtomicU64,
    inbound_rate_limit_waits: AtomicU64,
    inbound_block_decodes: AtomicU64,
    peer_blocks_duplicate_skipped: AtomicU64,
    peer_blocks_unlinkable_dropped: AtomicU64,
    peer_blocks_header_rejected: AtomicU64,
    votes_verified: AtomicU64,
    votes_dropped_below_lib: AtomicU64,
    votes_dropped_far_ahead: AtomicU64,
    votes_rejected_invalid: AtomicU64,
    votes_max_exceeded: AtomicU64,
    votes_early_dropped: AtomicU64,
    vote_verify_queue: AtomicU64,
    votes_early_buffered: AtomicU64,
    vote_threads: AtomicU64,
    votes_relay_suppressed_syncing: AtomicU64,
    votes_dropped_disabled: AtomicU64,
    pq_votes_dropped: AtomicU64,
    prerecover_block_mroot_mismatch_skips: AtomicU64,
    peer_blocks_execution_rejected: AtomicU64,
    outbound_block_decodes: AtomicU64,
    noncanonical_block_frames: AtomicU64,
    inbound_tx_dropped: AtomicU64,
    /// Inbound connection currently used as the inbound sync source and when it last made
    /// progress (PRR-048). One at a time, like Spring's single `sync_source`.
    inbound_sync_source: Mutex<Option<(u64, Instant)>>,
    /// `fork_db_root_num` advertised by each current block connection (PRR-046).
    peer_fork_db_roots: Mutex<HashMap<u64, u32>>,
    /// This node's P2P `node_id`, used for Spring's duplicate tie-break on outbound claims.
    local_node_id: std::sync::OnceLock<Checksum256>,
    /// Node-wide inbound byte budget (PRR-050), shared by the listener and outbound sessions.
    inbound_budget: std::sync::OnceLock<Arc<InboundBudget>>,
    state: RwLock<PeerRegistryState>,
}

impl std::fmt::Debug for PeerRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerRegistry")
            .field("peer_count", &self.peer_count())
            .field("active_node_count", &self.active_node_count())
            .field("stats", &self.stats())
            .finish()
    }
}

impl Default for PeerRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerRegistry {
    pub(crate) fn set_bp_transport(&self, service: Arc<dyn BpTransport>) -> anyhow::Result<()> {
        self.bp_transport
            .set(service)
            .map_err(|_| anyhow::anyhow!("BP transport already set"))
    }
    pub(crate) fn bp_transport(&self) -> Option<&Arc<dyn BpTransport>> {
        self.bp_transport.get()
    }

    pub(crate) fn set_topology_transport(
        &self,
        service: Arc<dyn TopologyTransport>,
    ) -> anyhow::Result<()> {
        self.topology
            .set(service)
            .map_err(|_| anyhow::anyhow!("topology transport already installed"))
    }

    pub(crate) fn topology_transport(&self) -> Option<&Arc<dyn TopologyTransport>> {
        self.topology.get()
    }

    /// Creates an empty shared [`PeerRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            topology: std::sync::OnceLock::new(),
            bp_transport: std::sync::OnceLock::new(),
            next_id: AtomicU64::new(1),
            active_count: AtomicUsize::new(0),
            duplicate_rejections: AtomicU64::new(0),
            duplicate_evictions: AtomicU64::new(0),
            consensus_lag_disconnects: AtomicU64::new(0),
            idle_timeouts: AtomicU64::new(0),
            inbound_sync_requests: AtomicU64::new(0),
            inbound_sync_stalls: AtomicU64::new(0),
            outbound_sync_stalls: AtomicU64::new(0),
            invalid_handshakes_rejected: AtomicU64::new(0),
            tx_frames_dropped: AtomicU64::new(0),
            consensus_frames_dropped: AtomicU64::new(0),
            tx_suppressed_skips: AtomicU64::new(0),
            inbound_queued_bytes: AtomicU64::new(0),
            inbound_queued_bytes_peak: AtomicU64::new(0),
            inbound_backpressure_waits: AtomicU64::new(0),
            outbound_pending_bytes: AtomicU64::new(0),
            outbound_pending_bytes_peak: AtomicU64::new(0),
            outbound_pending_dropped_blocks: AtomicU64::new(0),
            outbound_stale_blocks_ignored: AtomicU64::new(0),
            peers_disconnected_misbehavior: AtomicU64::new(0),
            unauthenticated_frames_rejected: AtomicU64::new(0),
            inbound_refused_host_limit: AtomicU64::new(0),
            inbound_refused_cooldown: AtomicU64::new(0),
            bp_preauth_refused: AtomicU64::new(0),
            bp_known_hosts: Arc::default(),
            inbound_trx_dropped_failure_budget: AtomicU64::new(0),
            inbound_trx_dropped_rate_limit: AtomicU64::new(0),
            inbound_rate_limit_waits: AtomicU64::new(0),
            inbound_block_decodes: AtomicU64::new(0),
            peer_blocks_duplicate_skipped: AtomicU64::new(0),
            peer_blocks_unlinkable_dropped: AtomicU64::new(0),
            peer_blocks_header_rejected: AtomicU64::new(0),
            votes_verified: AtomicU64::new(0),
            votes_dropped_below_lib: AtomicU64::new(0),
            votes_dropped_far_ahead: AtomicU64::new(0),
            votes_rejected_invalid: AtomicU64::new(0),
            votes_max_exceeded: AtomicU64::new(0),
            votes_early_dropped: AtomicU64::new(0),
            vote_verify_queue: AtomicU64::new(0),
            votes_early_buffered: AtomicU64::new(0),
            vote_threads: AtomicU64::new(0),
            votes_relay_suppressed_syncing: AtomicU64::new(0),
            votes_dropped_disabled: AtomicU64::new(0),
            pq_votes_dropped: AtomicU64::new(0),
            prerecover_block_mroot_mismatch_skips: AtomicU64::new(0),
            peer_blocks_execution_rejected: AtomicU64::new(0),
            outbound_block_decodes: AtomicU64::new(0),
            noncanonical_block_frames: AtomicU64::new(0),
            inbound_tx_dropped: AtomicU64::new(0),
            inbound_sync_source: Mutex::new(None),
            peer_fork_db_roots: Mutex::new(HashMap::new()),
            local_node_id: std::sync::OnceLock::new(),
            inbound_budget: std::sync::OnceLock::new(),
            state: RwLock::new(PeerRegistryState::default()),
        }
    }

    /// Records this node's P2P `node_id` for Spring's duplicate tie-break on outbound claims
    /// (PRR-048). The first value set wins; until one is set, an outbound session always evicts
    /// inbound holders of its `node_id`.
    pub fn set_local_node_id(&self, node_id: Checksum256) {
        let _ = self.local_node_id.set(node_id);
    }

    /// The node-wide inbound byte budget (PRR-050). The listener installs one sized from its
    /// configuration when it binds; outbound sessions of a node without a listener (or started
    /// before it, which the runtime never does) get the production defaults.
    pub(crate) fn inbound_budget(&self) -> Arc<InboundBudget> {
        Arc::clone(
            self.inbound_budget
                .get_or_init(|| Arc::new(InboundBudget::defaults())),
        )
    }

    /// Takes every block decode slot of the node-wide budget, so no `signed_block` frame can be
    /// decoded until the permit is dropped (tests).
    #[cfg(test)]
    pub(crate) fn hold_all_block_decode_slots(&self) -> OwnedSemaphorePermit {
        Arc::clone(&self.inbound_budget().block_decodes)
            .try_acquire_many_owned(MAX_CONCURRENT_BLOCK_DECODES as u32)
            .expect("all decode slots free")
    }

    /// The hosts that completed BP authentication with this node.
    pub(crate) fn bp_known_hosts(&self) -> &Arc<bp::KnownHosts> {
        &self.bp_known_hosts
    }

    /// Counts one private handshake refused by a listener's [`bp::PreauthBudget`].
    pub(crate) fn record_bp_preauth_refused(&self) {
        self.bp_preauth_refused.fetch_add(1, Ordering::Relaxed);
    }

    fn install_inbound_budget(&self, budget: InboundBudget) -> Arc<InboundBudget> {
        Arc::clone(self.inbound_budget.get_or_init(|| Arc::new(budget)))
    }

    /// This node's P2P `node_id`, if recorded with [`PeerRegistry::set_local_node_id`].
    #[must_use]
    pub fn local_node_id(&self) -> Option<Checksum256> {
        self.local_node_id.get().copied()
    }

    fn write_state(&self) -> std::sync::RwLockWriteGuard<'_, PeerRegistryState> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read_state(&self) -> std::sync::RwLockReadGuard<'_, PeerRegistryState> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Claims `node_id` for connection `id` under the PRR-048 rules of
    /// [`PeerRegistryState::check_claim`], evicting inbound holders a configured outbound session
    /// takes precedence over. Returns `false` (counting a duplicate rejection) when the claim is
    /// a duplicate; the connection then keeps its previous claim, if any.
    fn claim_node(
        &self,
        id: u64,
        node_id: Checksum256,
        outbound: bool,
        local_node_id: Option<Checksum256>,
        control: Option<InboundPeerControl>,
    ) -> bool {
        self.claim_node_with_bp(id, node_id, outbound, local_node_id, control, None, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn claim_node_with_bp(
        &self,
        id: u64,
        node_id: Checksum256,
        outbound: bool,
        local_node_id: Option<Checksum256>,
        control: Option<InboundPeerControl>,
        producer: Option<antelope_primitives::Name>,
        allow_overlap: bool,
    ) -> bool {
        let mut state = self.write_state();
        // Endpoint migration may briefly open two sockets to the same sentry. Only a pair
        // proved by the same producer, in the same direction, receives this exception.
        if state
            .holders
            .get(&node_id)
            .into_iter()
            .flatten()
            .filter_map(|holder| state.claims.get(holder))
            .any(|claim| {
                claim.authenticated_producer.is_some() && claim.authenticated_producer != producer
            })
        {
            self.duplicate_rejections.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let ordinary = state.check_claim(id, node_id, outbound, local_node_id);
        let overlap = allow_overlap
            && producer.is_some()
            && state.holders.get(&node_id).is_some_and(|holders| {
                let mut same = holders
                    .iter()
                    .filter_map(|id| state.claims.get(id))
                    .filter(|c| c.outbound == outbound);
                same.next()
                    .is_some_and(|first| first.authenticated_producer == producer)
                    && same.next().is_none()
            });
        let Some(evict) = ordinary.or_else(|| overlap.then(Vec::new)) else {
            self.duplicate_rejections.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        for evicted in evict {
            let Some(claim) = state.release_claim(evicted) else {
                continue;
            };
            // Stop gossiping to it right away; the connection unregisters itself when it exits.
            state.peers.remove(&evicted);
            self.duplicate_evictions.fetch_add(1, Ordering::Relaxed);
            if let Some(control) = claim.control
                && control.evict_duplicate()
            {
                tracing::info!(
                    "P2P    evicting inbound connection claiming node_id {node_id}: the configured outbound session to that node connected"
                );
            }
        }
        let control = match state.release_claim(id) {
            Some(previous) => control.or(previous.control),
            None => control,
        };
        state.add_claim(id, node_id, outbound, control);
        if let Some(claim) = state.claims.get_mut(&id) {
            claim.authenticated_producer = producer;
        }
        if let Some(entry) = state.peers.get_mut(&id) {
            entry.node_id = node_id;
        }
        let inbound = state.inbound_peer_count();
        self.active_count.store(inbound, Ordering::Release);
        true
    }

    fn reserve_inbound_node(
        &self,
        node_id: Checksum256,
        local_node_id: Checksum256,
        control: &InboundPeerControl,
    ) -> Option<u64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.claim_node(
            id,
            node_id,
            false,
            Some(local_node_id),
            Some(control.clone()),
        )
        .then_some(id)
    }

    fn attach_peer(&self, id: u64, entry: PeerEntry) {
        let mut state = self.write_state();
        if !state.claims.contains_key(&id) {
            // Evicted (or released) before its queues were attached: never gossip to it.
            return;
        }
        state.peers.insert(id, entry);
        let inbound = state.inbound_peer_count();
        self.active_count.store(inbound, Ordering::Release);
    }

    #[allow(clippy::too_many_arguments)]
    fn activate_inbound_peer(
        &self,
        id: u64,
        peer_addr: SocketAddr,
        node_id: Checksum256,
        consensus_tx: PeerQueue,
        tx_out_tx: PeerQueue,
        policy: PeerGossipPolicy,
        control: InboundPeerControl,
        blocks_connection: bool,
    ) {
        self.attach_peer(
            id,
            PeerEntry {
                peer_addr,
                node_id,
                consensus_tx,
                tx_out_tx,
                policy,
                inbound: true,
                blocks_connection,
                control: Some(control),
            },
        );
    }

    fn rebind_inbound_node(
        &self,
        id: u64,
        new_node_id: Checksum256,
        new_policy: PeerGossipPolicy,
        local_node_id: Checksum256,
    ) -> bool {
        let same = {
            let state = self.read_state();
            state
                .claims
                .get(&id)
                .is_some_and(|claim| claim.node_id == new_node_id)
        };
        if !same && !self.claim_node(id, new_node_id, false, Some(local_node_id), None) {
            return false;
        }
        let mut state = self.write_state();
        if let Some(entry) = state.peers.get_mut(&id) {
            entry.policy = new_policy;
        }
        true
    }

    /// Records whether connection `id` is a block connection after the peer re-handshaked
    /// (PRR-048): a `:trx` connection gets no blocks or votes (Spring
    /// `for_each_block_connection`), and switching back resumes them.
    pub(crate) fn set_blocks_connection(&self, id: u64, blocks_connection: bool) {
        let mut state = self.write_state();
        if let Some(entry) = state.peers.get_mut(&id) {
            entry.blocks_connection = blocks_connection;
        }
    }

    /// Forces transaction gossip suppression for connection `id` (a peer that re-handshaked
    /// with a `:blk` address), keeping any other policy override.
    pub(crate) fn tighten_tx_suppression(&self, id: u64) {
        let mut state = self.write_state();
        if let Some(entry) = state.peers.get_mut(&id) {
            entry.policy.suppress_tx_gossip = true;
        }
    }

    fn unregister(&self, id: u64) {
        let mut state = self.write_state();
        state.peers.remove(&id);
        state.release_claim(id);
        let inbound = state.inbound_peer_count();
        self.active_count.store(inbound, Ordering::Release);
        drop(state);
        self.note_peer_fork_db_root(id, None);
        self.release_inbound_sync(id);
    }

    /// Registers an outbound peer's `node_id` in the shared registry, returning an RAII
    /// [`OutboundPeerGuard`] that unregisters it on drop, or `None` if another outbound session
    /// already holds `node_id`. Inbound claims on `node_id` never block it (PRR-048): they are
    /// kept next to it when our `node_id` is lower (Spring's tie-break), and otherwise evicted
    /// with `go_away(duplicate)`.
    #[must_use]
    pub fn try_register_outbound(
        self: &Arc<Self>,
        node_id: Checksum256,
    ) -> Option<OutboundPeerGuard> {
        self.claim_outbound_session(self.allocate_session_id(), node_id, None, false)
    }

    /// Stops new broadcasts to an authenticated outgoing session. Its existing writer
    /// retains its queue and continues servicing already accepted frames until shutdown.
    pub(crate) fn begin_bp_drain(&self, id: u64) -> Option<PeerQueue> {
        let mut state = self.write_state();
        let claim = state.claims.get(&id)?;
        if !claim.outbound || claim.authenticated_producer.is_none() {
            return None;
        }
        state.peers.remove(&id).map(|entry| entry.consensus_tx)
    }

    pub(crate) fn allocate_session_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn claim_outbound_session(
        self: &Arc<Self>,
        token: u64,
        node_id: Checksum256,
        producer: Option<antelope_primitives::Name>,
        allow_overlap: bool,
    ) -> Option<OutboundPeerGuard> {
        self.claim_node_with_bp(
            token,
            node_id,
            true,
            self.local_node_id(),
            None,
            producer,
            allow_overlap,
        )
        .then(|| OutboundPeerGuard {
            registry: Arc::clone(self),
            token,
            node_id,
        })
    }

    /// Registers an outbound peer `node_id` (see [`PeerRegistry::try_register_outbound`]),
    /// returning an opaque lease token or `None` if it is a duplicate.
    #[must_use]
    pub fn register_outbound_node_id(&self, node_id: Checksum256) -> Option<u64> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.claim_node(id, node_id, true, self.local_node_id(), None)
            .then_some(id)
    }

    /// Releases an outbound peer `node_id` lease token previously acquired via
    /// [`PeerRegistry::register_outbound_node_id`].
    pub fn unregister_outbound_node_id(&self, token: u64) {
        self.unregister(token);
    }

    /// Returns `true` if `node_id` is currently registered by any active inbound or outbound peer.
    #[must_use]
    pub fn contains_node_id(&self, node_id: &Checksum256) -> bool {
        self.read_state().holders.contains_key(node_id)
    }

    /// Returns a snapshot of all currently active peer `node_id`s (inbound and outbound).
    #[must_use]
    pub fn active_node_ids(&self) -> Vec<Checksum256> {
        self.read_state().holders.keys().copied().collect()
    }

    /// Returns the total number of registered active peer `node_id`s (inbound + outbound).
    #[must_use]
    pub fn active_node_count(&self) -> usize {
        self.read_state().holders.len()
    }

    /// Aggregate handshaked connections and freshest head advertised over them.
    pub(crate) fn topology_peers(&self) -> (usize, u32) {
        let state = self.read_state();
        let best = state
            .peers
            .values()
            .filter_map(|p| p.control.as_ref())
            .map(|control| control.inner.peer_head.load(Ordering::Acquire))
            .max()
            .unwrap_or(0);
        (state.peers.len(), best)
    }

    /// Returns the number of active handshaked inbound server peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Updates the [`PeerGossipPolicy`] of every active connection to `node_id`.
    /// Returns `true` if at least one was found and updated.
    pub fn set_peer_gossip_policy(&self, node_id: &Checksum256, policy: PeerGossipPolicy) -> bool {
        let mut state = self.write_state();
        let ids = state.holders.get(node_id).cloned().unwrap_or_default();
        let mut updated = false;
        for id in ids {
            if let Some(entry) = state.peers.get_mut(&id) {
                entry.policy = policy;
                updated = true;
            }
        }
        updated
    }

    /// Returns the active [`PeerGossipPolicy`] of a connection to `node_id`.
    #[must_use]
    pub fn peer_gossip_policy(&self, node_id: &Checksum256) -> Option<PeerGossipPolicy> {
        let state = self.read_state();
        state
            .holders
            .get(node_id)?
            .iter()
            .find_map(|id| state.peers.get(id).map(|entry| entry.policy))
    }

    /// Makes inbound connection `id` the inbound sync source unless another connection holds
    /// that role and made progress within [`SYNC_RESPONSE_TIMEOUT`] (PRR-048).
    fn try_acquire_inbound_sync(&self, id: u64, now: Instant) -> bool {
        let mut source = self
            .inbound_sync_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match *source {
            Some((owner, _)) if owner == id => true,
            Some((_, progress))
                if now.saturating_duration_since(progress) < SYNC_RESPONSE_TIMEOUT =>
            {
                false
            }
            _ => {
                *source = Some((id, now));
                true
            }
        }
    }

    /// Records sync progress of inbound connection `id` while it is the sync source.
    fn note_inbound_sync_progress(&self, id: u64, now: Instant) {
        let mut source = self
            .inbound_sync_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((owner, progress)) = source.as_mut()
            && *owner == id
        {
            *progress = now;
        }
    }

    /// Gives up the inbound sync source role if connection `id` holds it; returns whether it
    /// did.
    fn release_inbound_sync(&self, id: u64) -> bool {
        let mut source = self
            .inbound_sync_source
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if source.is_some_and(|(owner, _)| owner == id) {
            *source = None;
            true
        } else {
            false
        }
    }

    /// Returns a snapshot of the registry's P2P hardening counters.
    #[must_use]
    pub fn stats(&self) -> P2pServerStats {
        P2pServerStats {
            duplicate_rejections: self.duplicate_rejections.load(Ordering::Relaxed),
            duplicate_evictions: self.duplicate_evictions.load(Ordering::Relaxed),
            consensus_lag_disconnects: self.consensus_lag_disconnects.load(Ordering::Relaxed),
            idle_timeouts: self.idle_timeouts.load(Ordering::Relaxed),
            inbound_sync_requests: self.inbound_sync_requests.load(Ordering::Relaxed),
            inbound_sync_stalls: self.inbound_sync_stalls.load(Ordering::Relaxed),
            outbound_sync_stalls: self.outbound_sync_stalls.load(Ordering::Relaxed),
            invalid_handshakes_rejected: self.invalid_handshakes_rejected.load(Ordering::Relaxed),
            tx_frames_dropped: self.tx_frames_dropped.load(Ordering::Relaxed),
            consensus_frames_dropped: self.consensus_frames_dropped.load(Ordering::Relaxed),
            tx_suppressed_skips: self.tx_suppressed_skips.load(Ordering::Relaxed),
            inbound_queued_bytes: self.inbound_queued_bytes.load(Ordering::Relaxed),
            inbound_queued_bytes_peak: self.inbound_queued_bytes_peak.load(Ordering::Relaxed),
            inbound_backpressure_waits: self.inbound_backpressure_waits.load(Ordering::Relaxed),
            outbound_pending_bytes: self.outbound_pending_bytes.load(Ordering::Relaxed),
            outbound_pending_bytes_peak: self.outbound_pending_bytes_peak.load(Ordering::Relaxed),
            outbound_pending_dropped_blocks: self
                .outbound_pending_dropped_blocks
                .load(Ordering::Relaxed),
            outbound_stale_blocks_ignored: self
                .outbound_stale_blocks_ignored
                .load(Ordering::Relaxed),
            peers_disconnected_misbehavior: self
                .peers_disconnected_misbehavior
                .load(Ordering::Relaxed),
            unauthenticated_frames_rejected: self
                .unauthenticated_frames_rejected
                .load(Ordering::Relaxed),
            inbound_refused_host_limit: self.inbound_refused_host_limit.load(Ordering::Relaxed),
            inbound_refused_cooldown: self.inbound_refused_cooldown.load(Ordering::Relaxed),
            bp_preauth_refused: self.bp_preauth_refused.load(Ordering::Relaxed),
            inbound_trx_dropped_failure_budget: self
                .inbound_trx_dropped_failure_budget
                .load(Ordering::Relaxed),
            inbound_trx_dropped_rate_limit: self
                .inbound_trx_dropped_rate_limit
                .load(Ordering::Relaxed),
            inbound_rate_limit_waits: self.inbound_rate_limit_waits.load(Ordering::Relaxed),
            inbound_block_decodes: self.inbound_block_decodes.load(Ordering::Relaxed),
            peer_blocks_duplicate_skipped: self
                .peer_blocks_duplicate_skipped
                .load(Ordering::Relaxed),
            peer_blocks_unlinkable_dropped: self
                .peer_blocks_unlinkable_dropped
                .load(Ordering::Relaxed),
            peer_blocks_header_rejected: self.peer_blocks_header_rejected.load(Ordering::Relaxed),
            votes_verified: self.votes_verified.load(Ordering::Relaxed),
            votes_dropped_below_lib: self.votes_dropped_below_lib.load(Ordering::Relaxed),
            votes_dropped_far_ahead: self.votes_dropped_far_ahead.load(Ordering::Relaxed),
            votes_rejected_invalid: self.votes_rejected_invalid.load(Ordering::Relaxed),
            votes_max_exceeded: self.votes_max_exceeded.load(Ordering::Relaxed),
            votes_early_dropped: self.votes_early_dropped.load(Ordering::Relaxed),
            vote_verify_queue: self.vote_verify_queue.load(Ordering::Relaxed),
            votes_early_buffered: self.votes_early_buffered.load(Ordering::Relaxed),
            vote_threads: self.vote_threads.load(Ordering::Relaxed),
            votes_relay_suppressed_syncing: self
                .votes_relay_suppressed_syncing
                .load(Ordering::Relaxed),
            votes_dropped_disabled: self.votes_dropped_disabled.load(Ordering::Relaxed),
            pq_votes_dropped: self.pq_votes_dropped.load(Ordering::Relaxed),
            prerecover_block_mroot_mismatch_skips: self
                .prerecover_block_mroot_mismatch_skips
                .load(Ordering::Relaxed),
            peer_blocks_execution_rejected: self
                .peer_blocks_execution_rejected
                .load(Ordering::Relaxed),
            outbound_block_decodes: self.outbound_block_decodes.load(Ordering::Relaxed),
            noncanonical_block_frames: self.noncanonical_block_frames.load(Ordering::Relaxed),
            inbound_tx_dropped: self.inbound_tx_dropped.load(Ordering::Relaxed),
        }
    }

    /// Adds `bytes` to the outbound sync sessions' buffered out-of-order block gauge (PRR-051).
    pub(crate) fn add_outbound_pending_bytes(&self, bytes: usize) {
        let now = self
            .outbound_pending_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed)
            .saturating_add(bytes as u64);
        self.outbound_pending_bytes_peak
            .fetch_max(now, Ordering::Relaxed);
    }

    /// Removes `bytes` from the outbound buffered out-of-order block gauge (PRR-051).
    pub(crate) fn sub_outbound_pending_bytes(&self, bytes: usize) {
        self.outbound_pending_bytes
            .fetch_sub(bytes as u64, Ordering::Relaxed);
    }

    /// Counts one out-of-order block an outbound session refused to buffer (PRR-051).
    pub(crate) fn record_outbound_pending_drop(&self) {
        self.outbound_pending_dropped_blocks
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one block an outbound session ignored as stale (at or below LIB, PRR-051).
    pub(crate) fn record_stale_block_ignored(&self) {
        self.outbound_stale_blocks_ignored
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one received `signed_block` frame that was not canonically encoded.
    pub(crate) fn record_noncanonical_block_frame(&self) {
        self.noncanonical_block_frames
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one `signed_block` decode by an outbound session (PRR-050).
    pub(crate) fn record_outbound_block_decode(&self) {
        self.outbound_block_decodes.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer block rejected for an execution-class failure (PRR-051).
    pub(crate) fn record_peer_block_execution_rejected(&self) {
        self.peer_blocks_execution_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one frame rejected before a valid handshake without being decoded (PRR-050).
    fn record_unauthenticated_frame_rejected(&self) {
        self.unauthenticated_frames_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one inbound connection refused at accept time by the per-host limits.
    fn record_inbound_refused(&self, refusal: crate::p2p_admission::Refusal) {
        match refusal {
            crate::p2p_admission::Refusal::HostLimit => &self.inbound_refused_host_limit,
            crate::p2p_admission::Refusal::CoolingDown => &self.inbound_refused_cooldown,
        }
        .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one gossiped transaction dropped unexecuted because its host's budget of failed
    /// transactions was used up.
    pub(crate) fn record_inbound_trx_dropped_failure_budget(&self) {
        self.inbound_trx_dropped_failure_budget
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one transaction dropped unexecuted because its peer was over the per-peer limit.
    fn record_inbound_trx_dropped_rate_limit(&self) {
        self.inbound_trx_dropped_rate_limit
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one message that waited for its peer's rate limit before being handled.
    fn record_inbound_rate_limit_wait(&self) {
        self.inbound_rate_limit_waits
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one inbound `signed_block` decode (PRR-050).
    fn record_inbound_block_decode(&self) {
        self.inbound_block_decodes.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer block skipped as a duplicate without pre-recovery (PRR-047).
    pub(crate) fn record_peer_block_duplicate_skipped(&self) {
        self.peer_blocks_duplicate_skipped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one inbound peer block dropped as unlinkable without pre-recovery (PRR-047).
    pub(crate) fn record_peer_block_unlinkable_dropped(&self) {
        self.peer_blocks_unlinkable_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer block rejected by the header pre-check (PRR-047).
    pub(crate) fn record_peer_block_header_rejected(&self) {
        self.peer_blocks_header_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer vote verified as valid off the chain writer (PRR-046).
    pub(crate) fn record_vote_verified(&self) {
        self.votes_verified.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer vote dropped because its block is at or below LIB (PRR-046).
    pub(crate) fn record_vote_below_lib(&self) {
        self.votes_dropped_below_lib.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer vote dropped because its block is too far above our head (PRR-046).
    pub(crate) fn record_vote_far_ahead(&self) {
        self.votes_dropped_far_ahead.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer vote rejected for a bad signature or an unknown finalizer key (PRR-046).
    pub(crate) fn record_vote_rejected(&self) {
        self.votes_rejected_invalid.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one connection closed for exceeding its vote quota (PRR-046).
    pub(crate) fn record_vote_max_exceeded(&self) {
        self.votes_max_exceeded.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts `n` early votes dropped from the early-vote buffer (PRR-046).
    pub(crate) fn record_votes_early_dropped(&self, n: u64) {
        self.votes_early_dropped.fetch_add(n, Ordering::Relaxed);
    }

    /// Updates the vote verification queue and early-vote buffer gauges (PRR-046).
    pub(crate) fn set_vote_gauges(&self, queued: u64, early_buffered: u64) {
        self.vote_verify_queue.store(queued, Ordering::Relaxed);
        self.votes_early_buffered
            .store(early_buffered, Ordering::Relaxed);
    }

    /// Publishes the number of vote verification threads (Spring `vote-threads`, PRR-046).
    pub(crate) fn set_vote_threads(&self, threads: u64) {
        self.vote_threads.store(threads, Ordering::Relaxed);
    }

    /// Counts one vote not relayed because this node is catching up to a peer's LIB (PRR-046).
    pub(crate) fn record_vote_relay_suppressed_syncing(&self) {
        self.votes_relay_suppressed_syncing
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer vote dropped because vote processing is disabled (`vote-threads = 0`).
    pub(crate) fn record_vote_dropped_disabled(&self) {
        self.votes_dropped_disabled.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer post-quantum Savanna vote (variant `14`) dropped on arrival (PRR-046).
    pub(crate) fn record_pq_vote_dropped(&self) {
        self.pq_votes_dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one peer block whose receipts did not hash to its `transaction_mroot`, so none of
    /// its signatures was pre-recovered (PRR-047).
    pub(crate) fn record_prerecover_mroot_mismatch_skip(&self) {
        self.prerecover_block_mroot_mismatch_skips
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records the `fork_db_root_num` (LIB) connection `id` advertised in its latest handshake,
    /// or forgets it (`None`) for a transaction-only connection (PRR-046). Spring tracks the
    /// highest LIB of its current block connections as `sync_known_fork_db_root_num`.
    pub(crate) fn note_peer_fork_db_root(&self, id: u64, root: Option<u32>) {
        let mut roots = self
            .peer_fork_db_roots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match root {
            Some(root) => {
                roots.insert(id, root);
            }
            None => {
                roots.remove(&id);
            }
        }
    }

    /// Highest `fork_db_root_num` (LIB) advertised by a current block connection (Spring
    /// `sync_known_fork_db_root_num`), `0` without one.
    #[must_use]
    pub(crate) fn known_peer_fork_db_root(&self) -> u32 {
        self.peer_fork_db_roots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .copied()
            .max()
            .unwrap_or(0)
    }

    /// `true` while this node, at head `head_block_num`, is catching up to a block a peer
    /// already considers irreversible (Spring `sync_manager::syncing_from_peer()`, the
    /// `lib_catchup` stage). Spring relays no vote meanwhile (`bcast_vote_message`).
    #[must_use]
    pub(crate) fn syncing_from_peer(&self, head_block_num: u32) -> bool {
        head_block_num < self.known_peer_fork_db_root()
    }

    /// Counts one peer disconnected for protocol misbehavior (PRR-051).
    pub(crate) fn record_misbehavior_disconnect(&self) {
        self.peers_disconnected_misbehavior
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one handshaked connection closed by the idle timeout (PRR-048).
    pub(crate) fn record_idle_timeout(&self) {
        self.idle_timeouts.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one outbound session closed because its sync range stalled.
    pub(crate) fn record_outbound_sync_stall(&self) {
        self.outbound_sync_stalls.fetch_add(1, Ordering::Relaxed);
    }

    /// Counts one handshake rejected by [`handshake_is_valid`].
    pub(crate) fn record_invalid_handshake(&self) {
        self.invalid_handshakes_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Sends `frame` to every handshaked block connection's consensus queue except the excluded
    /// ones (`exclude_addr` matches inbound connections, `exclude_id` any connection id) and
    /// every other connection to the same remote `node_id` (PRR-048). Transaction-only (`:trx`)
    /// connections get no blocks or votes, as Spring's `bcast_block` / `bcast_vote_msg` use
    /// `for_each_block_connection`. A connection whose queue is full has fallen behind on blocks
    /// and votes: it is disconnected so it resyncs, never silently skipped (PRR-049).
    pub(crate) fn broadcast_consensus_frame_except(
        &self,
        frame: Vec<u8>,
        exclude_addr: Option<SocketAddr>,
        exclude_id: Option<u64>,
    ) -> usize {
        // One shared copy of the frame for every peer; each peer's queue is charged its size.
        let block_num = consensus_block_num(&frame);
        let frame: Arc<[u8]> = frame.into();
        let state = self.read_state();
        let excluded_nodes = state.excluded_node_ids(exclude_addr, exclude_id);
        let mut sent = 0usize;
        for (&id, entry) in &state.peers {
            if !entry.blocks_connection
                || PeerRegistryState::is_excluded(
                    id,
                    entry,
                    exclude_addr,
                    exclude_id,
                    &excluded_nodes,
                )
            {
                continue;
            }
            // Spring bcast_block skips peers syncing from us.
            let result = if let (Some(num), Some(control)) = (block_num, &entry.control) {
                let mut serving = control.inner.serving.state();
                if !serving.allows_live_block(control, num) {
                    continue;
                }
                let result = entry.consensus_tx.try_enqueue(&frame);
                if result.is_ok() {
                    serving.sent_through = serving.sent_through.max(num);
                }
                result
            } else {
                entry.consensus_tx.try_enqueue(&frame)
            };
            match result {
                Ok(()) => sent += 1,
                Err(EnqueueError::Full) => {
                    self.consensus_frames_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    if let Some(control) = &entry.control
                        && control.disconnect_lagging()
                    {
                        self.consensus_lag_disconnects
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            "P2P    {} peer {} (node_id {}) fell behind on blocks and votes (consensus queue full: {} frames, byte budget {}); disconnecting so it resyncs",
                            if entry.inbound { "inbound" } else { "outbound" },
                            entry.peer_addr,
                            entry.node_id,
                            entry.consensus_tx.tx.max_capacity(),
                            entry.consensus_tx.budget
                        );
                    }
                }
                Err(EnqueueError::Closed) => {}
            }
        }
        sent
    }

    /// Sends `frame` to every handshaked connection's transaction queue except the excluded
    /// ones (and every other connection to their `node_id`s, PRR-048) and those with
    /// transaction gossip suppressed. Transactions are dropped (and counted)
    /// for a peer whose queue is full.
    pub(crate) fn broadcast_tx_frame_except(
        &self,
        frame: Vec<u8>,
        exclude_addr: Option<SocketAddr>,
        exclude_id: Option<u64>,
    ) -> usize {
        let frame: Arc<[u8]> = frame.into();
        let state = self.read_state();
        let excluded_nodes = state.excluded_node_ids(exclude_addr, exclude_id);
        let mut sent = 0usize;
        for (&id, entry) in &state.peers {
            if PeerRegistryState::is_excluded(id, entry, exclude_addr, exclude_id, &excluded_nodes)
            {
                continue;
            }
            if entry.policy.suppress_tx_gossip {
                self.tx_suppressed_skips.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match entry.tx_out_tx.try_enqueue(&frame) {
                Ok(()) => sent += 1,
                Err(EnqueueError::Full) => {
                    self.tx_frames_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(EnqueueError::Closed) => {}
            }
        }
        sent
    }
}

struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(max_per_sec: u32) -> Self {
        let rate = f64::from(max_per_sec.max(1));
        Self {
            capacity: rate,
            tokens: rate,
            refill_per_sec: rate,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
    }

    fn allow(&mut self) -> bool {
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Time until the next token, zero if one is available. At most one refill interval
    /// (`1 / rate`), since the bucket refills continuously.
    fn time_to_next_token(&mut self) -> Duration {
        self.refill();
        if self.tokens >= 1.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64((1.0 - self.tokens) / self.refill_per_sec)
        }
    }

    /// Waits until a token is available and takes it.
    async fn take(&mut self) {
        while !self.allow() {
            // Never a zero-length sleep, so rounding cannot turn this into a busy loop.
            let wait = self.time_to_next_token().max(Duration::from_micros(100));
            tokio::time::sleep(wait).await;
        }
    }
}

/// Async Antelope binary P2P server handle supporting live broadcasts and graceful shutdown.
pub struct P2pServerHandle {
    local_addr: SocketAddr,
    max_frame_bytes: usize,
    registry: Arc<PeerRegistry>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl P2pServerHandle {
    /// Returns the actual bound TCP [`SocketAddr`] (useful when binding `:0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns the number of currently handshaked peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.registry.peer_count()
    }

    /// Returns the shared [`PeerRegistry`] backing this server for cross-direction outbound
    /// peer `node_id` deduplication (e.g., via `GossipHub` or outbound dial loops).
    #[must_use]
    pub fn peer_registry(&self) -> Arc<PeerRegistry> {
        Arc::clone(&self.registry)
    }

    /// Returns `true` if `node_id` is currently connected in the shared [`PeerRegistry`].
    #[must_use]
    pub fn is_node_connected(&self, node_id: &Checksum256) -> bool {
        self.registry.contains_node_id(node_id)
    }

    /// Returns a snapshot of all active peer `node_id`s tracked by the shared [`PeerRegistry`].
    #[must_use]
    pub fn connected_node_ids(&self) -> Vec<Checksum256> {
        self.registry.active_node_ids()
    }

    /// Dynamically updates the [`PeerGossipPolicy`] for an active inbound peer by `node_id`.
    pub fn set_peer_gossip_policy(&self, node_id: &Checksum256, policy: PeerGossipPolicy) -> bool {
        self.registry.set_peer_gossip_policy(node_id, policy)
    }

    /// Returns the current [`PeerGossipPolicy`] for an active inbound peer by `node_id`.
    #[must_use]
    pub fn peer_gossip_policy(&self, node_id: &Checksum256) -> Option<PeerGossipPolicy> {
        self.registry.peer_gossip_policy(node_id)
    }

    /// Returns a snapshot of P2P hardening counters (duplicate rejections, queue drops, tx skips).
    #[must_use]
    pub fn stats(&self) -> P2pServerStats {
        self.registry.stats()
    }

    /// Broadcasts a raw `fc::raw`-encoded `SignedBlock` (variant `7`) to current block peers
    /// via each peer's high-priority consensus queue, returning the number of peers enqueued.
    #[must_use]
    pub fn broadcast_raw_signed_block(&self, raw_signed_block: Vec<u8>) -> usize {
        self.broadcast_raw_signed_block_except(raw_signed_block, None)
    }

    pub(crate) fn broadcast_raw_signed_block_except(
        &self,
        raw_signed_block: Vec<u8>,
        exclude_peer: Option<SocketAddr>,
    ) -> usize {
        let Some(frame) = encode_raw_variant_frame(7, &raw_signed_block, self.max_frame_bytes)
        else {
            return 0;
        };
        self.registry
            .broadcast_consensus_frame_except(frame, exclude_peer, None)
    }

    /// Broadcasts a raw `fc::raw`-encoded `packed_transaction` (variant `8`) to all non-isolated,
    /// non-`:blk` handshaked peers via each peer's bounded low-priority transaction queue,
    /// returning the number of peers enqueued.
    #[must_use]
    pub fn broadcast_packed_transaction(&self, raw_packed_trx: Vec<u8>) -> usize {
        self.broadcast_packed_transaction_except(raw_packed_trx, None)
    }

    pub(crate) fn broadcast_packed_transaction_except(
        &self,
        raw_packed_trx: Vec<u8>,
        exclude_peer: Option<SocketAddr>,
    ) -> usize {
        let Some(frame) = encode_raw_variant_frame(8, &raw_packed_trx, self.max_frame_bytes) else {
            return 0;
        };
        self.registry
            .broadcast_tx_frame_except(frame, exclude_peer, None)
    }

    /// Broadcasts a Savanna [`VoteMessage`] (variant `9`) to all handshaked peers via each peer's
    /// high-priority consensus queue, returning the number of peers enqueued.
    #[must_use]
    pub fn broadcast_vote(&self, vote: &VoteMessage) -> usize {
        self.broadcast_vote_except(vote, None)
    }

    pub(crate) fn broadcast_vote_except(
        &self,
        vote: &VoteMessage,
        exclude_peer: Option<SocketAddr>,
    ) -> usize {
        let Ok(payload) = encode_vote_payload(vote) else {
            return 0;
        };
        let Some(frame) = frame_payload(&payload, self.max_frame_bytes) else {
            return 0;
        };
        self.registry
            .broadcast_consensus_frame_except(frame, exclude_peer, None)
    }

    /// Broadcasts a Post-Quantum Savanna [`WirePqVoteMessage`] (variant `14`) to all handshaked
    /// peers via each peer's high-priority consensus queue, returning the number of peers enqueued.
    #[must_use]
    pub fn broadcast_pq_vote(&self, vote: &WirePqVoteMessage) -> usize {
        self.broadcast_pq_vote_except(vote, None)
    }

    pub(crate) fn broadcast_pq_vote_except(
        &self,
        vote: &WirePqVoteMessage,
        exclude_peer: Option<SocketAddr>,
    ) -> usize {
        let Ok(payload) = encode_pq_vote_payload(vote) else {
            return 0;
        };
        let Some(frame) = frame_payload(&payload, self.max_frame_bytes) else {
            return 0;
        };
        self.registry
            .broadcast_consensus_frame_except(frame, exclude_peer, None)
    }

    /// Signals the accept loop and all active peer tasks to shut down cleanly.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and awaits completion of the listener task.
    pub async fn wait_stopped(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.accept_task.await;
    }
}

/// Entry point for binding and spawning an Antelope binary P2P TCP server.
pub struct P2pServer;

impl P2pServer {
    /// Binds a TCP listener on `config.listen_addr` and spawns the P2P accept & peer loops.
    pub async fn bind(
        config: P2pServerConfig,
        provider: Arc<dyn BlockProvider>,
    ) -> Result<(P2pServerHandle, mpsc::Receiver<InboundP2pEvent>), P2pError> {
        Self::bind_with_registry(config, provider, Arc::new(PeerRegistry::new())).await
    }

    /// Binds a TCP listener on `config.listen_addr` backed by a caller-supplied shared
    /// [`PeerRegistry`] (enabling unified duplicate-`node_id` deduplication across inbound and
    /// outbound P2P sessions).
    pub async fn bind_with_registry(
        mut config: P2pServerConfig,
        provider: Arc<dyn BlockProvider>,
        registry: Arc<PeerRegistry>,
    ) -> Result<(P2pServerHandle, mpsc::Receiver<InboundP2pEvent>), P2pError> {
        // Both ends must advertise the extension on a normal full-node session.
        if !topology_transport::normal_session(&config.p2p_address) {
            if config.bp_auth_mode == BpMode::Required {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "BP authentication requires a full-node P2P address",
                )
                .into());
            }
            config.bp_auth_mode = BpMode::Off;
        }
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        registry.set_local_node_id(config.node_id);
        if config.bp_auth_mode != BpMode::Off && registry.bp_transport().is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "BP listener requires authentication service",
            )
            .into());
        }
        if topology_transport::normal_session(&config.p2p_address) {
            crate::p2p::advertise_extensions(
                &mut config.agent,
                registry.topology_transport().is_some(),
                config.bp_auth_mode != BpMode::Off,
            );
        }
        // One budget per listener. Only the record of authenticated hosts is the node's.
        let preauth = Arc::new(bp::PreauthBudget::new(Arc::clone(
            registry.bp_known_hosts(),
        )));
        let admission = crate::p2p_admission::InboundAdmission::new(config.inbound_admission);
        let max_frame_bytes = config.max_frame_bytes;

        let peer_slots = Arc::new(Semaphore::new(config.max_peers.max(1)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        // Room for every event the block budget admits plus every vote and transaction their
        // sub-budgets admit, so a send never has to wait for (or drop) anything.
        let (event_tx, event_rx) = mpsc::channel(
            DEFAULT_INBOUND_EVENT_QUEUE + INBOUND_VOTE_QUEUE_EVENTS + INBOUND_TX_QUEUE_EVENTS,
        );
        let budget = registry.install_inbound_budget(InboundBudget::new(&config));

        let config = Arc::new(config);
        let registry_clone = Arc::clone(&registry);

        let accept_task = tokio::spawn(async move {
            let mut shutdown = shutdown_rx;
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else {
                            continue;
                        };
                        // Refused hosts are dropped here, before a task, a buffer or a
                        // peer slot is spent on them.
                        let host_slot = match admission.admit(peer_addr.ip()) {
                            Ok(slot) => slot,
                            Err(refusal) => {
                                registry_clone.record_inbound_refused(refusal);
                                continue;
                            }
                        };
                        // A pending private proof never consumes an established peer's slot.
                        let established_slots = Arc::clone(&peer_slots);
                        let preauth = Arc::clone(&preauth);
                        let (preauth_slot, permit) = if config.bp_auth_mode == BpMode::Required {
                            let Some(slot) = preauth.admit(peer_addr.ip()) else {
                                registry_clone.record_bp_preauth_refused();
                                continue;
                            };
                            (Some(slot), None)
                        } else {
                            let Ok(slot) = Arc::clone(&established_slots).try_acquire_owned() else {
                                continue;
                            };
                            (None, Some(slot))
                        };
                        let cfg = Arc::clone(&config);
                        let prov = Arc::clone(&provider);
                        let reg = Arc::clone(&registry_clone);
                        let ev_tx = event_tx.clone();
                        let peer_budget = Arc::clone(&budget);
                        let peer_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_peer_connection(
                                stream,
                                peer_addr,
                                host_slot,
                                cfg,
                                prov,
                                reg,
                                ev_tx,
                                peer_budget,
                                preauth,
                                preauth_slot,
                                established_slots,
                                permit,
                                peer_shutdown,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok((
            P2pServerHandle {
                local_addr,
                max_frame_bytes,
                registry,
                shutdown_tx,
                accept_task,
            },
            event_rx,
        ))
    }
}

pub(crate) fn frame_payload(payload: &[u8], max_frame_bytes: usize) -> Option<Vec<u8>> {
    if payload.is_empty() || payload.len() > max_frame_bytes {
        return None;
    }
    let len_u32 = u32::try_from(payload.len()).ok()?;
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&len_u32.to_le_bytes());
    frame.extend_from_slice(payload);
    Some(frame)
}

pub(crate) fn encode_raw_variant_frame(
    tag: u32,
    raw_body: &[u8],
    max_frame_bytes: usize,
) -> Option<Vec<u8>> {
    let mut w = FcWriter::new();
    w.write_varuint32(tag);
    let prefix = w.into_bytes();
    let total_len = prefix.len().checked_add(raw_body.len())?;
    if total_len == 0 || total_len > max_frame_bytes {
        return None;
    }
    let len_u32 = u32::try_from(total_len).ok()?;
    let mut frame = Vec::with_capacity(4 + total_len);
    frame.extend_from_slice(&len_u32.to_le_bytes());
    frame.extend_from_slice(&prefix);
    frame.extend_from_slice(raw_body);
    Some(frame)
}

fn encode_net_message_frame(msg: &NetMessage, max_frame_bytes: usize) -> Option<Vec<u8>> {
    let payload = msg.encode_payload().ok()?;
    frame_payload(&payload, max_frame_bytes)
}

pub(crate) fn encode_vote_payload(
    vote: &VoteMessage,
) -> Result<Vec<u8>, antelope_primitives::CodecError> {
    let mut w = FcWriter::new();
    w.write_varuint32(9);
    vote.block_id.fc_encode(&mut w)?;
    vote.strong.fc_encode(&mut w)?;
    vote.finalizer_key.fc_encode(&mut w)?;
    vote.sig.fc_encode(&mut w)?;
    Ok(w.into_bytes())
}

/// Encodes a Post-Quantum Savanna [`WirePqVoteMessage`] as a `net_message` variant `14` payload.
pub fn encode_pq_vote_payload(
    vote: &WirePqVoteMessage,
) -> Result<Vec<u8>, antelope_primitives::CodecError> {
    let mut w = FcWriter::new();
    w.write_varuint32(14);
    vote.fc_encode(&mut w)?;
    Ok(w.into_bytes())
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(0))
        .unwrap_or(0)
}

fn build_server_handshake(
    config: &P2pServerConfig,
    provider: &dyn BlockProvider,
    generation: i16,
) -> HandshakeMessage {
    let head = provider.head_info();
    HandshakeMessage {
        network_version: LIGHT_CLIENT_NETWORK_VERSION,
        chain_id: config.chain_id,
        node_id: config.node_id,
        key: WirePublicKey::K1([0u8; 33]),
        time: now_ns(),
        token: Checksum256::ZERO,
        sig: WireSignature::K1([0u8; 65]),
        p2p_address: config.p2p_address.clone(),
        fork_db_root_num: head.lib_block_num,
        fork_db_root_id: head.lib_block_id,
        fork_db_head_num: head.head_block_num,
        fork_db_head_id: head.head_block_id,
        os: std::env::consts::OS.to_owned(),
        agent: config.agent.clone(),
        generation,
    }
}

/// Locally encoded consensus frames have a four-byte length and a one-byte variant tag.
fn consensus_block_num(frame: &[u8]) -> Option<u32> {
    let payload = frame.get(4..)?;
    match payload.first() {
        Some(7) => signed_block_frame_num(payload, 1),
        _ => None,
    }
}

/// Number of the block in a `signed_block` frame payload whose body starts at `tag_len`, read
/// from the header's `previous` id (after `timestamp`, `producer` and `confirmed`) without
/// decoding the frame; `None` for a payload too short to hold it.
fn signed_block_frame_num(payload: &[u8], tag_len: usize) -> Option<u32> {
    const PREVIOUS_OFFSET: usize = 4 + 8 + 2;
    let start = tag_len.checked_add(PREVIOUS_OFFSET)?;
    let prev = payload.get(start..start.checked_add(4)?)?;
    Some(u32::from_be_bytes([prev[0], prev[1], prev[2], prev[3]]).wrapping_add(1))
}

/// Spring `populate_handshake` skips a handshake when our head did not change since the last
/// one and that one went out less than this long ago.
const HANDSHAKE_RESEND_DELAY: Duration = Duration::from_millis(50);

/// `true` when a re-handshake (generation > 1) from a block connection must be answered with our
/// handshake, as Spring `sync_manager::recv_handshake` does: only in case 1, when our head is
/// below the peer's `fork_db_root_num` (and not the same head, case 0), and not when Spring's
/// `populate_handshake` would skip it (same head as the last handshake sent, under
/// [`HANDSHAKE_RESEND_DELAY`] ago). In every other case Spring sends no handshake back.
fn rehandshake_reply_due(
    ours: ChainHeadInfo,
    peer: &HandshakeMessage,
    last_sent: Option<(Checksum256, Instant)>,
    now: Instant,
) -> bool {
    if ours.head_block_id == peer.fork_db_head_id || ours.head_block_num >= peer.fork_db_root_num {
        return false;
    }
    !last_sent.is_some_and(|(head_id, at)| {
        head_id == ours.head_block_id && now.saturating_duration_since(at) < HANDSHAKE_RESEND_DELAY
    })
}

/// Spring `config::block_interval_ms`.
const BLOCK_INTERVAL_MS: u128 = 500;

/// Spring `sync_manager::min_blocks_distance`: half the blocks produced in one keepalive
/// interval (`p2p-keepalive-interval-ms / block_interval_ms / 2`, 10 by default). A peer whose
/// head is within this many blocks of our LIB gets no `last_irr_catch_up` notice.
pub(crate) fn min_blocks_distance(keepalive_interval: Duration) -> u32 {
    u32::try_from(keepalive_interval.as_millis() / BLOCK_INTERVAL_MS / 2).unwrap_or(u32::MAX)
}

/// Spring `make_block_id`: an id carrying only `block_num` (big-endian in its first four bytes),
/// a cheap way to tell a peer a block number where a block id is expected.
pub(crate) fn make_block_id(block_num: u32) -> Checksum256 {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256::from_bytes(bytes)
}

/// What Spring `sync_manager::recv_handshake` sends back on a handshake from a block
/// connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RehandshakeReply {
    /// Same head (case 0), the peer is ahead of us (case 3, our sync handles it), a case 1
    /// reply throttled like `populate_handshake`, or a case 2 notice withheld from a
    /// first-generation handshake at `proto_version_t::base`.
    Nothing,
    /// Case 1: our head is below the peer's LIB; send our handshake so it can sync us.
    Handshake,
    /// Case 2 (`last_irr_catch_up`: the peer's head is below our LIB) or case 4 (`catch_up`:
    /// our head is at or above the peer's). Case 4.1 adds a `catch_up` request for the peer's
    /// branch when its head is on a fork of ours.
    Notice(NoticeMessage, Option<RequestMessage>),
    /// Case 4.1 alone: Spring sends the `catch_up` request even when it withholds the case 4
    /// notice from a first-generation handshake at `proto_version_t::base`.
    Request(RequestMessage),
}

impl RehandshakeReply {
    /// The `notice_message` and `request_message` of this reply, in Spring's order; empty for
    /// [`RehandshakeReply::Nothing`] and [`RehandshakeReply::Handshake`]. Used on a peer's first
    /// handshake, which our own handshake has just answered.
    pub(crate) fn into_sync_messages(self) -> Vec<NetMessage> {
        match self {
            Self::Nothing | Self::Handshake => Vec::new(),
            Self::Notice(notice, request) => std::iter::once(NetMessage::Notice(notice))
                .chain(request.map(NetMessage::Request))
                .collect(),
            Self::Request(request) => vec![NetMessage::Request(request)],
        }
    }
}

/// Spring `sync_manager::recv_handshake` sends its case 2 and case 4 notices only when
/// `msg.generation > 1 || c->protocol_version > proto_version_t::base`: every current Spring
/// peer gets them on its first handshake too.
pub(crate) fn handshake_gets_sync_notices(peer: &HandshakeMessage) -> bool {
    peer.generation > 1 || peer.protocol_version() > PROTO_VERSION_BASE
}

/// Spring `sync_manager::recv_handshake` for a handshake (first or later) from a block
/// connection, with no network latency allowance (`nblk_combined_latency == 0`):
///
/// 0. same head id: nothing;
/// 1. our head below the peer's `fork_db_root_num`: our handshake (see
///    [`rehandshake_reply_due`] for the throttle);
/// 2. our LIB above the peer's head plus `min_blocks_distance`: a `last_irr_catch_up` notice
///    with our LIB, head and earliest available block, so a peer LIB-syncing from us learns
///    the new LIB to sync to (without it, it stalls on blocks it cannot link);
/// 3. the peer's head above ours: nothing (we sync from it);
/// 4. otherwise a `catch_up` notice with our head, plus (4.1) a `catch_up` request when the
///    peer's head is not on our branch (`peer_head_on_fork`, evaluated only then).
///
/// The notices go out only when [`handshake_gets_sync_notices`]; the earliest available block
/// (`known_blocks.ids[1]`) only to a peer at `proto_version_t::block_range` or later.
pub(crate) async fn rehandshake_reply(
    ours: ChainHeadInfo,
    peer: &HandshakeMessage,
    earliest_available: u32,
    min_blocks_distance: u32,
    last_handshake_sent: Option<(Checksum256, Instant)>,
    now: Instant,
    peer_head_on_fork: impl std::future::Future<Output = bool>,
) -> RehandshakeReply {
    if ours.head_block_id == peer.fork_db_head_id {
        return RehandshakeReply::Nothing;
    }
    if ours.head_block_num < peer.fork_db_root_num {
        return if rehandshake_reply_due(ours, peer, last_handshake_sent, now) {
            RehandshakeReply::Handshake
        } else {
            RehandshakeReply::Nothing
        };
    }
    let notify = handshake_gets_sync_notices(peer);
    let block_range = peer.protocol_version() >= PROTO_VERSION_BLOCK_RANGE;
    let known_blocks = |mode| {
        let mut ids = vec![ours.head_block_id];
        if block_range {
            ids.push(make_block_id(earliest_available));
        }
        SelectIds {
            mode,
            pending: ours.head_block_num,
            ids,
        }
    };
    if ours.lib_block_num > peer.fork_db_head_num.saturating_add(min_blocks_distance) {
        if !notify {
            return RehandshakeReply::Nothing;
        }
        return RehandshakeReply::Notice(
            NoticeMessage {
                known_trx: SelectIds {
                    mode: IdListMode::LastIrrCatchUp,
                    pending: ours.lib_block_num,
                    ids: Vec::new(),
                },
                known_blocks: known_blocks(IdListMode::LastIrrCatchUp),
            },
            None,
        );
    }
    if ours.head_block_num >= peer.fork_db_head_num {
        let request = peer_head_on_fork.await.then(|| RequestMessage {
            req_trx: SelectIds::default(),
            req_blocks: SelectIds {
                mode: IdListMode::CatchUp,
                pending: 0,
                ids: Vec::new(),
            },
        });
        if !notify {
            return request.map_or(RehandshakeReply::Nothing, RehandshakeReply::Request);
        }
        return RehandshakeReply::Notice(
            NoticeMessage {
                known_trx: SelectIds::default(),
                known_blocks: known_blocks(IdListMode::CatchUp),
            },
            request,
        );
    }
    RehandshakeReply::Nothing
}

async fn write_frame_timed(
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    frame: &[u8],
    timeout: Duration,
) -> Result<(), P2pError> {
    tokio::time::timeout(timeout, writer.write_all(frame))
        .await
        .map_err(|_| P2pError::Timeout(timeout))??;
    tokio::time::timeout(timeout, writer.flush())
        .await
        .map_err(|_| P2pError::Timeout(timeout))??;
    Ok(())
}

/// Cancel-safe reader of length-prefixed frames for a listener connection.
///
/// The read loop races the next frame against shutdown, close requests and handshake resend
/// requests in a `tokio::select!`. `AsyncReadExt::read_exact` is not cancel-safe: a frame read
/// part-way when another branch wins would lose its bytes and the stream its frame alignment.
/// This reader keeps the header and payload progress, and the current frame's deadline, across
/// cancelled polls (like `p2p::P2pReadHalf`), so a cancelled poll never drops a byte and never
/// restarts the header (idle) or body timeout.
struct FrameReader {
    reader: tokio::net::tcp::OwnedReadHalf,
    max_frame_bytes: usize,
    hdr: [u8; 4],
    hdr_pos: usize,
    body: crate::p2p::FrameBody,
    /// `true` once the header of the current frame is complete.
    in_body: bool,
    /// Deadline of the current stage (header or body) and the timeout it was derived from.
    deadline: Option<(tokio::time::Instant, Duration)>,
}

impl FrameReader {
    fn new(reader: tokio::net::tcp::OwnedReadHalf, max_frame_bytes: usize) -> Self {
        Self {
            reader,
            max_frame_bytes,
            hdr: [0u8; 4],
            hdr_pos: 0,
            body: Default::default(),
            in_body: false,
            deadline: None,
        }
    }

    fn reset(&mut self) {
        self.hdr_pos = 0;
        self.body = Default::default();
        self.in_body = false;
        self.deadline = None;
    }

    /// Reads the next frame payload. The header must complete within `header_timeout` of the
    /// first poll for this frame, the body within `body_timeout` of the header completing.
    /// Cancel-safe: dropping the future keeps all progress for the next call.
    async fn next_frame(
        &mut self,
        header_timeout: Duration,
        body_timeout: Duration,
    ) -> Result<Vec<u8>, P2pError> {
        if !self.in_body {
            let (deadline, timeout) = *self.deadline.get_or_insert_with(|| {
                (tokio::time::Instant::now() + header_timeout, header_timeout)
            });
            while self.hdr_pos < 4 {
                let n = match tokio::time::timeout_at(
                    deadline,
                    self.reader.read(&mut self.hdr[self.hdr_pos..]),
                )
                .await
                {
                    Ok(Ok(0)) => {
                        self.reset();
                        return Err(P2pError::Closed);
                    }
                    Ok(Ok(n)) => n,
                    Ok(Err(e)) => {
                        self.reset();
                        return Err(P2pError::Io(e));
                    }
                    Err(_) => {
                        self.reset();
                        return Err(P2pError::Timeout(timeout));
                    }
                };
                self.hdr_pos += n;
            }
            // SB-06 mandatory check strictly BEFORE allocating the frame payload buffer!
            let len = u32::from_le_bytes(self.hdr) as usize;
            if len == 0 || len > self.max_frame_bytes {
                self.reset();
                return Err(P2pError::FrameTooLarge {
                    len,
                    max: self.max_frame_bytes,
                });
            }
            self.in_body = true;
            self.deadline = Some((tokio::time::Instant::now() + body_timeout, body_timeout));
        }
        let (deadline, timeout) = *self
            .deadline
            .get_or_insert_with(|| (tokio::time::Instant::now() + body_timeout, body_timeout));
        let len = u32::from_le_bytes(self.hdr) as usize;
        let result = tokio::time::timeout_at(deadline, self.body.read(&mut self.reader, len))
            .await
            .unwrap_or(Err(P2pError::Timeout(timeout)));
        self.reset();
        result
    }
}

/// Hands a charged event to the node runtime, waiting for channel space instead of dropping it
/// (PRR-050). Returns `false` when the connection must close (server shutdown or writer exit).
/// A runtime that stopped consuming events is not this peer's fault: the event is discarded and
/// the connection stays up.
async fn forward_inbound_event(
    event_tx: &mpsc::Sender<InboundP2pEvent>,
    event: InboundP2pEvent,
    shutdown_rx: &mut watch::Receiver<bool>,
    consensus_tx: &PeerQueue,
) -> bool {
    until_connection_closed(event_tx.send(event), shutdown_rx, consensus_tx)
        .await
        .is_some()
}

async fn send_go_away_best_effort(
    consensus_tx: &PeerQueue,
    reason: GoAwayReason,
    node_id: Checksum256,
    max_frame_bytes: usize,
    timeout: Duration,
) {
    let ga = NetMessage::GoAway(GoAwayMessage { reason, node_id });
    if let Some(frame) = encode_net_message_frame(&ga, max_frame_bytes) {
        let _ = tokio::time::timeout(timeout, consensus_tx.send(frame)).await;
    }
}

/// Spring `connection::is_valid`'s check of the LIB a handshake advertises: a
/// `fork_db_root_num` above the peer's own `fork_db_head_num` is invalid. Such a handshake is
/// answered with `go_away(fatal_other)` and the connection closed, as Spring does; its LIB is
/// never recorded, so it cannot put this node in LIB catch-up (no vote relay) without the peer
/// ever having to serve a block (a root above its head is never asked for).
pub(crate) fn handshake_is_valid(hs: &HandshakeMessage) -> bool {
    hs.fork_db_root_num <= hs.fork_db_head_num
}

/// `true` when a handshake `p2p_address` (`host:port[:trx|:blk] - id`) marks the connection
/// transaction-only (Spring `connection_types::transactions_only`): such a peer is never asked
/// for blocks and its `sync_request_message`s are ignored (`is_blocks_connection`).
pub(crate) fn is_transactions_only_address(p2p_address: &str) -> bool {
    p2p_address.contains(":trx")
}

/// Block number a `notice_message` says the peer has (Spring `handle_message(notice_message)`):
/// `known_blocks.pending` and the block of `known_blocks.ids[0]` for a `catch_up` or
/// `last_irr_catch_up` notice, `None` for any other notice (PRR-048, PRR-049).
pub(crate) fn notice_peer_head(notice: &NoticeMessage) -> Option<u32> {
    match notice.known_blocks.mode {
        IdListMode::CatchUp | IdListMode::LastIrrCatchUp => {
            let from_id = notice
                .known_blocks
                .ids
                .first()
                .map_or(0, antelope_primitives::BlockHeader::num_from_id);
            Some(notice.known_blocks.pending.max(from_id))
        }
        _ => None,
    }
}

/// Spring `peer_sync_state::sync_t`: why a range of blocks is being served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerSyncType {
    /// `sync_request_message` (Spring `peer_sync`).
    PeerSync,
    /// `request_message` `catch_up`: head catch-up (Spring `peer_catchup`).
    PeerCatchup,
    /// `request_message` `normal` with a requested id and the peer's head id, sent after a
    /// `block_nack` exchange (Spring `block_nack`).
    BlockNack,
}

/// Spring `peer_sync_state` (`peer_requested`): blocks `start..=end` were requested and `last`
/// is the last one queued for the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerRequested {
    start: u32,
    end: u32,
    last: u32,
    sync_type: PeerSyncType,
}

impl PeerRequested {
    /// Spring `peer_sync_state::valid()`, including its limit of fewer than 100 blocks for a
    /// `block_nack` range.
    fn valid(&self) -> bool {
        let valid = self.start > 0
            && self.end >= self.start
            && self.last >= self.start - 1
            && self.last <= self.end;
        if valid && self.sync_type == PeerSyncType::BlockNack {
            self.end - self.start < 100
        } else {
            valid
        }
    }
}

#[derive(Debug, Default)]
struct SyncServeState {
    /// Last advertised or pending handshake target, independent of the peer's progress.
    advertised_head: Option<u32>,
    last_refresh: Option<Instant>,
    /// Live deliveries and completed ranges keep a receive-only peer current between
    /// handshakes. Never use our own sends to advance inbound sync or advertised heads.
    sent_through: u32,
    /// The final requested block still has to clear the lower-priority sync queue.
    draining: bool,
    /// Spring `peer_requested`: the range being served, if any.
    requested: Option<PeerRequested>,
    /// Bumped when the range is cancelled, ends, or is replaced, never when only its end is
    /// raised: the serving task fetches a block without the lock held and uses this to tell
    /// whether the range it fetched for is still the one in progress.
    range_gen: u64,
    /// `fork_db_root_num` of the peer's latest handshake (Spring `peer_fork_db_root_num`).
    peer_root: u32,
    /// A `catch_up` request arrived while our head is `0`: Spring answers with
    /// `notice_message{known_blocks: {normal, pending 0}}`.
    empty_notice: bool,
    /// A `catch_up` request named a block we do not know: Spring sends
    /// `go_away(benign_other)` and closes.
    unknown_block: bool,
}

impl SyncServeState {
    fn behind(&self, control: &InboundPeerControl, num: u32) -> bool {
        let peer_head = control.inner.peer_head.load(Ordering::Acquire);
        num.saturating_sub(peer_head.max(self.sent_through))
            > min_blocks_distance(DEFAULT_KEEPALIVE_INTERVAL)
    }

    fn allows_live_block(&self, control: &InboundPeerControl, num: u32) -> bool {
        if self.requested.is_some() || self.draining {
            return false;
        }
        if self.behind(control, num) {
            // The gap may have opened after the last range drained. Let the serving
            // task check the actual chain head outside the registry lock.
            if self.advertised_head.is_some_and(|head| num > head) {
                control.inner.serving.notify.notify_one();
            }
            return false;
        }
        true
    }

    /// Returns the deadline for a deferred refresh, if any.
    fn refresh_if_behind(&mut self, control: &InboundPeerControl, head: u32) -> Option<Instant> {
        let advertised = self.advertised_head?;
        if head <= advertised || self.requested.is_some() || !self.behind(control, head) {
            return None;
        }
        // A peer that finished our advertised range needs the next target immediately.
        // Otherwise throttle reminders while the chain advances and the peer is idle.
        const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
        let now = Instant::now();
        if self.sent_through < advertised
            && let Some(last) = self.last_refresh
            && now < last + REFRESH_INTERVAL
        {
            return Some(last + REFRESH_INTERVAL);
        }
        self.advertised_head = Some(head);
        self.last_refresh = Some(now);
        control.request_handshake();
        None
    }

    /// Ends the range in progress, if any.
    fn reset_requested(&mut self) {
        if self.requested.take().is_some() {
            self.range_gen = self.range_gen.wrapping_add(1);
        }
    }

    /// Spring `connection::blk_send_branch(msg_head_num, fork_db_root_num, head_num, type)`
    /// (unsigned arithmetic wraps as in C++). Returns `true` when a new range must be served.
    fn send_branch(
        &mut self,
        msg_head_num: u32,
        fork_db_root_num: u32,
        head_num: u32,
        sync_type: PeerSyncType,
    ) -> bool {
        let next = match self.requested {
            None => {
                let last = if msg_head_num != 0 {
                    msg_head_num
                } else {
                    fork_db_root_num
                };
                PeerRequested {
                    start: last.wrapping_add(1),
                    end: head_num,
                    last,
                    sync_type,
                }
            }
            Some(current) => {
                let last = if msg_head_num != 0 {
                    msg_head_num
                } else {
                    current.last.min(fork_db_root_num)
                };
                let end = current.end.max(head_num);
                if current.start <= last.wrapping_add(1) && current.end >= end {
                    // Nothing to do, send in progress.
                    return false;
                }
                PeerRequested {
                    start: last.wrapping_add(1),
                    end,
                    last,
                    sync_type,
                }
            }
        };
        self.range_gen = self.range_gen.wrapping_add(1);
        if next.valid() {
            self.requested = Some(next);
            true
        } else {
            // Spring: "nothing to enqueue".
            self.requested = None;
            false
        }
    }
}

#[derive(Debug)]
struct SyncServeShared {
    state: Mutex<SyncServeState>,
    notify: Notify,
    /// `false` on a transaction-only (`:trx`) connection, where Spring ignores
    /// `sync_request_message` and block `request_message`s (`is_blocks_connection`).
    blocks_connection: AtomicBool,
}

impl SyncServeShared {
    fn state(&self) -> std::sync::MutexGuard<'_, SyncServeState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Spring `handle_message(sync_request_message)`.
    fn sync_request(&self, sr: SyncRequestMessage) {
        {
            let mut state = self.state();
            if sr.end_block == 0 {
                state.reset_requested();
                return;
            }
            if !self.blocks_connection.load(Ordering::Acquire) {
                // Spring: "received sync_request_message on transaction only connection,
                // ignoring".
                return;
            }
            if sr.start_block == 0 || sr.end_block < sr.start_block {
                return;
            }
            // No cap on the range, as in Spring: a requester asks for `sync-fetch-span` blocks
            // (1000 by default, unbounded by configuration) and closes the connection if the
            // last one never arrives. Serving is lazy (one block at a time into the bounded sync
            // queue) and the range state is a few integers, so the size costs nothing up front.
            // A range in progress (of any kind) only has its end raised, as in Spring.
            match state.requested.as_mut() {
                Some(current) => current.end = current.end.max(sr.end_block),
                None => {
                    state.range_gen = state.range_gen.wrapping_add(1);
                    state.requested = Some(PeerRequested {
                        start: sr.start_block,
                        end: sr.end_block,
                        last: sr.start_block - 1,
                        sync_type: PeerSyncType::PeerSync,
                    });
                }
            }
        }
        self.notify.notify_one();
    }
}

/// What the serving task does next.
enum SyncServeJob {
    /// Block `num` of the range of generation `gen`.
    Num(u32, u64),
    /// `notice_message{known_blocks: {normal, pending 0}}` (our head is `0`).
    EmptyNotice,
    /// `go_away(benign_other)` and close: the peer asked for a block we do not know.
    UnknownBlock,
}

/// Serves one connection's `sync_request_message` and `request_message` (PRR-049), for inbound
/// connections and outbound sessions alike, like Spring `net_plugin` serving every connection
/// regardless of direction.
///
/// Requests are recorded by the reader and served by a separate task that waits for room in the
/// connection's sync queue, so the reader never blocks on a slow peer (two peers serving each
/// other cannot deadlock) and served blocks never fill the live consensus queue. Both requests
/// share Spring's single `peer_requested` range:
///
/// - `sync_request_message` (`handle_message(sync_request_message)`): `end_block == 0` cancels
///   the range in progress, a request while a range is in progress only raises its end, and when
///   a block of a `peer_sync` range cannot be fetched the range ends with
///   `go_away(benign_other)` and the connection is closed (the peer redials and asks someone
///   else). Ranges are not capped (Spring serves the whole `[start, end]`).
/// - `request_message` (`handle_message(request_message)`): `catch_up` serves the branch from
///   the peer's head (or its LIB) through our head (`blk_send_branch`); `normal` with exactly the
///   requested id and the peer's head id (`[req_id, peer_head_id]`) is handled exactly as Spring's
///   `blk_send_branch_from_nack_request(ids[0], ids[1])` call does: from our LIB when the
///   requested id is not on our branch, otherwise from the block numbered like the peer's head,
///   through our head. Blocks we lack in
///   such a range just end it. Any other request with blocks or transaction ids, or more than two
///   block ids, closes the connection without a `go_away_message`, as Spring `close()` does.
///   Spring never answers a `request_message` with `block_nack`; neither do we.
///
/// On a transaction-only connection ([`Self::set_blocks_connection`]) block requests are
/// ignored, as Spring does.
pub(crate) struct PeerSyncServer {
    shared: Arc<SyncServeShared>,
    provider: Arc<dyn BlockProvider>,
    control: InboundPeerControl,
    task: JoinHandle<()>,
}

// Peers alone must never occupy every slot. Leave room for a concurrent
// HTTP read and a writer fork-switch fallback, even during sustained catch-up.
pub(crate) const MAX_PEER_BLOCK_JOBS: usize = crate::node_runtime::MAX_COLD_READERS - 2;

// Queue peers asynchronously *before* submitting synchronous provider work.
// A dropped connection may leave a blocking job running. Keep its slot in the
// job until the provider has actually released its files, not in the caller.
async fn peer_block_lookup<T: Send + 'static>(
    provider: &Arc<dyn BlockProvider>,
    read: impl FnOnce(&dyn BlockProvider) -> Option<T> + Send + 'static,
) -> Option<T> {
    static JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_PEER_BLOCK_JOBS);
    let permit = JOBS.acquire().await.expect("static semaphore never closes");
    let provider = Arc::clone(provider);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read(provider.as_ref())
    })
    .await
    .unwrap_or_else(|error| {
        tracing::warn!(%error, "P2P block lookup worker failed");
        None
    })
}

impl PeerSyncServer {
    /// Spawns the serving task, which sends block (and control) frames into `out`. When a
    /// requested `peer_sync` range cannot be completed, or a `catch_up` request names a block we
    /// do not know, it queues `go_away(benign_other)` (with `node_id`) after the blocks already
    /// served, waits for it to be written, and closes the connection through `control`
    /// ([`PeerCloseCause::SyncUnavailable`]).
    pub(crate) fn spawn(
        provider: Arc<dyn BlockProvider>,
        out: PeerQueue,
        max_frame_bytes: usize,
        control: InboundPeerControl,
        node_id: Checksum256,
    ) -> Self {
        let shared = Arc::clone(&control.inner.serving);
        let task_shared = Arc::clone(&shared);
        let task_provider = Arc::clone(&provider);
        let task_control = control.clone();
        let task = tokio::spawn(async move {
            let provider = task_provider;
            let control = task_control;
            let go_away_and_close = || async {
                let go_away = NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::BenignOther,
                    node_id,
                });
                if let Some(frame) = encode_net_message_frame(&go_away, max_frame_bytes)
                    && out.send_charged(frame).await.is_ok()
                {
                    let _ = tokio::time::timeout(SYNC_GO_AWAY_FLUSH_TIMEOUT, out.drained()).await;
                }
                control.close_sync_unavailable();
            };
            loop {
                let job = {
                    let mut state = task_shared.state();
                    if std::mem::take(&mut state.unknown_block) {
                        Some(SyncServeJob::UnknownBlock)
                    } else if std::mem::take(&mut state.empty_notice) {
                        Some(SyncServeJob::EmptyNotice)
                    } else {
                        state.requested.map(|requested| {
                            SyncServeJob::Num(requested.last.wrapping_add(1), state.range_gen)
                        })
                    }
                };
                let mut final_block = false;
                let frame = match job {
                    None => {
                        // Also reached after the final write drains, even if no more
                        // live blocks arrive to wake us.
                        let mut retry_at = None;
                        if task_shared.blocks_connection.load(Ordering::Acquire) {
                            let head = provider.head_info().head_block_num;
                            retry_at = task_shared.state().refresh_if_behind(&control, head);
                        }
                        // Recheck the latest head at cooldown expiry even if broadcasts stop.
                        let notified = task_shared.notify.notified();
                        if let Some(deadline) = retry_at {
                            let _ = tokio::time::timeout_at(deadline.into(), notified).await;
                        } else {
                            notified.await;
                        }
                        continue;
                    }
                    Some(SyncServeJob::UnknownBlock) => {
                        tracing::info!(
                            "P2P    peer asked for a block we do not know (request_message catch_up); sending go_away(benign_other) and closing"
                        );
                        go_away_and_close().await;
                        break;
                    }
                    Some(SyncServeJob::EmptyNotice) => {
                        let notice = NetMessage::Notice(NoticeMessage {
                            known_trx: crate::p2p::SelectIds::default(),
                            known_blocks: crate::p2p::SelectIds {
                                mode: IdListMode::Normal,
                                pending: 0,
                                ids: Vec::new(),
                            },
                        });
                        let Some(frame) = encode_net_message_frame(&notice, max_frame_bytes) else {
                            continue;
                        };
                        frame
                    }
                    Some(SyncServeJob::Num(num, gen_seen)) => {
                        let frame = peer_block_lookup(&provider, move |provider| {
                            provider
                                .get_raw_block_by_num(num)
                                .and_then(|raw| encode_raw_variant_frame(7, &raw, max_frame_bytes))
                        })
                        .await;
                        let missing = {
                            let mut state = task_shared.state();
                            if state.range_gen != gen_seen {
                                // Cancelled (and maybe replaced) while the block was fetched:
                                // it belongs to a range the peer no longer wants (Spring
                                // flushes it).
                                continue;
                            }
                            let Some(requested) = state.requested.as_mut() else {
                                continue;
                            };
                            if frame.is_some() {
                                // Advance against the current end, which the peer may have
                                // raised meanwhile. Spring resets `peer_requested` once its last
                                // block is queued, so a later request starts a new range.
                                requested.last = num;
                                if requested.last >= requested.end {
                                    // A fresh sync range can rewind an optimistic live send
                                    // estimate. A block_nack may just repair an older block.
                                    state.sent_through = match requested.sync_type {
                                        PeerSyncType::BlockNack => state.sent_through.max(num),
                                        _ => num,
                                    };
                                    state.reset_requested();
                                    state.draining = true;
                                    final_block = true;
                                }
                                None
                            } else {
                                // Not available (or not encodable). Even if the peer raised the
                                // end in the meantime, the range cannot continue past a block we
                                // lack.
                                let sync_type = requested.sync_type;
                                state.reset_requested();
                                Some(sync_type)
                            }
                        };
                        match (frame, missing) {
                            (Some(frame), _) => frame,
                            (None, Some(PeerSyncType::PeerSync) | None) => {
                                tracing::info!(
                                    "P2P    unable to fetch block #{num} of a peer's requested sync range; sending go_away(benign_other) and closing"
                                );
                                go_away_and_close().await;
                                break;
                            }
                            (None, Some(_)) => {
                                // Spring: likely in the middle of a fork switch, which announces
                                // the new blocks anyway; the catch-up range just ends.
                                tracing::debug!(
                                    "P2P    unable to fetch block #{num} of a peer's catch-up range; resetting it"
                                );
                                continue;
                            }
                        }
                    }
                };
                if out.send_charged(frame).await.is_err() {
                    break;
                }
                if final_block {
                    // Live frames preempt sync frames. Do not let a tip overtake the tail
                    // of this range, even if enqueueing its last block had to wait.
                    out.drained().await;
                    task_shared.state().draining = false;
                }
            }
        });
        Self {
            shared,
            provider,
            control,
            task,
        }
    }

    /// Marks the connection as carrying blocks (`true`, the default) or transactions only
    /// (`false`, its handshake `p2p_address` ends in `:trx`). Updated on every handshake.
    pub(crate) fn set_blocks_connection(&self, blocks: bool) {
        self.shared
            .blocks_connection
            .store(blocks, Ordering::Release);
    }

    /// Records the `fork_db_root_num` of the peer's latest handshake (Spring
    /// `peer_fork_db_root_num`), where a `catch_up` branch starts when the peer's head is
    /// unknown or on a fork.
    pub(crate) fn set_peer_fork_db_root(&self, root: u32) {
        self.shared.state().peer_root = root;
    }

    /// Records a `sync_request_message` from the peer.
    pub(crate) fn sync_request(&self, sr: SyncRequestMessage) {
        self.shared.sync_request(sr);
    }

    /// Spring `block_on_fork`: `(on_fork, unknown)` for block `id` against the block we hold at
    /// its number. An unknown block also counts as on a fork, as in Spring.
    pub(crate) async fn block_on_fork(&self, id: &Checksum256) -> (bool, bool) {
        let num = antelope_primitives::BlockHeader::num_from_id(id);
        let mine = peer_block_lookup(&self.provider, move |p| p.block_id_for_num(num)).await;
        (mine != Some(*id), mine.is_none())
    }

    /// Spring `handle_message(request_message)`; see the type docs.
    pub(crate) async fn request(&self, req: &RequestMessage) {
        if req.req_blocks.ids.len() > 2 {
            tracing::warn!(
                "P2P    invalid request_message with {} block ids; closing",
                req.req_blocks.ids.len()
            );
            self.control.close_invalid_request();
            return;
        }
        let blocks = self.shared.blocks_connection.load(Ordering::Acquire);
        match req.req_blocks.mode {
            IdListMode::CatchUp => {
                if blocks {
                    let id = req
                        .req_blocks
                        .ids
                        .last()
                        .copied()
                        .unwrap_or(Checksum256::ZERO);
                    self.blk_send_branch(&id).await;
                }
                return;
            }
            IdListMode::Normal => {
                if req.req_blocks.ids.len() == 2 && req.req_trx.ids.is_empty() {
                    if blocks {
                        // Spring passes `ids[0]` (the requested id) as `msg_head_id` and
                        // `ids[1]` (the peer's head id) as `req_id`; kept as is for wire parity.
                        self.blk_send_branch_from_nack_request(
                            &req.req_blocks.ids[0],
                            &req.req_blocks.ids[1],
                        )
                        .await;
                    }
                } else {
                    tracing::warn!(
                        "P2P    invalid request_message, req_blocks.mode = normal; closing"
                    );
                    self.control.close_invalid_request();
                }
                return;
            }
            _ => {}
        }
        match req.req_trx.mode {
            IdListMode::None if !req.req_trx.ids.is_empty() => {
                tracing::warn!(
                    "P2P    invalid request_message, req_trx.mode = none with {} ids; closing",
                    req.req_trx.ids.len()
                );
                self.control.close_invalid_request();
            }
            IdListMode::Normal => {
                tracing::warn!("P2P    invalid request_message, req_trx.mode = normal; closing");
                self.control.close_invalid_request();
            }
            _ => {}
        }
    }

    /// Spring `connection::blk_send_branch(msg_head_id)` (`request_message` `catch_up`).
    async fn blk_send_branch(&self, msg_head_id: &Checksum256) {
        let head_num = self.provider.head_info().head_block_num;
        let root = self.shared.state().peer_root;
        let notify = if head_num == 0 {
            self.shared.state().empty_notice = true;
            true
        } else if root == 0 {
            // No handshake yet (Spring: `fork_db_root_id` is null).
            false
        } else {
            let num = antelope_primitives::BlockHeader::num_from_id(msg_head_id);
            // Never retain the range mutex while waiting for a disk lookup.
            let (on_fork, unknown) = if num == 0 {
                (false, false)
            } else {
                self.block_on_fork(msg_head_id).await
            };
            let mut state = self.shared.state();
            if unknown {
                state.unknown_block = true;
                true
            } else {
                // On a fork: start at the peer's LIB, otherwise after its head.
                state.send_branch(
                    if on_fork { 0 } else { num },
                    root,
                    head_num,
                    PeerSyncType::PeerCatchup,
                )
            }
        };
        if notify {
            self.shared.notify.notify_one();
        }
    }

    /// Spring `connection::blk_send_branch_from_nack_request(msg_head_id, req_id)`
    /// (`request_message` `normal`).
    async fn blk_send_branch_from_nack_request(
        &self,
        msg_head_id: &Checksum256,
        req_id: &Checksum256,
    ) {
        let (on_fork, _) = self.block_on_fork(msg_head_id).await;
        let head = self.provider.head_info();
        // Spring passes the block before the first one to send (`--n`, unsigned).
        let last = if on_fork {
            // Send from our LIB when the peer is on a fork (or its head is unknown to us).
            head.lib_block_num.wrapping_sub(1)
        } else {
            antelope_primitives::BlockHeader::num_from_id(req_id).wrapping_sub(1)
        };
        let notify =
            self.shared
                .state()
                .send_branch(last, 0, head.head_block_num, PeerSyncType::BlockNack);
        if notify {
            self.shared.notify.notify_one();
        }
    }
}

impl Drop for PeerSyncServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Requests blocks from an inbound peer that is ahead of us (PRR-048), mirroring Spring's
/// `sync_manager`, which syncs from any connection regardless of direction.
///
/// One inbound connection at a time is the sync source ([`PeerRegistry`] lease). It asks for
/// `head + 1 ..= min(peer_head, head + batch)` and the next chunk as soon as the previous one has
/// arrived. A source that delivers nothing for [`SYNC_RESPONSE_TIMEOUT`] has its range cancelled
/// (`end_block == 0`) and the connection is closed without a `go_away_message`, so another peer
/// takes over and its LIB stops counting towards LIB catch-up, like Spring's `sync_timeout`
/// (`sync_reassign_fetch`, then `close(true)`). Small leads (live relay in flight) are
/// only acted on once our head stayed put for [`INBOUND_SYNC_PATIENCE`].
///
/// Progress, which resets the stall timer, is a block of the range arriving (Spring
/// `sync_recv_block` resets `sync_wait` on receipt, before decode and apply), a block from the
/// source being validated, or blocks from the source still waiting in our own inbound
/// pipeline (`queued`): a source is never closed because our chain writer is slow to apply
/// what it already delivered. Only validated blocks advance the range.
#[allow(clippy::too_many_arguments)]
async fn run_inbound_sync_driver(
    conn_id: u64,
    peer_addr: SocketAddr,
    control: InboundPeerControl,
    provider: Arc<dyn BlockProvider>,
    registry: Arc<PeerRegistry>,
    consensus_tx: PeerQueue,
    queued: QueuedPeerBlocks,
    batch: u32,
    max_frame_bytes: usize,
) {
    let batch = batch.max(1);
    let mut requested_end: u32 = 0;
    let mut last_received: u32 = 0;
    let mut last_delivered: u32 = 0;
    let mut last_progress = Instant::now();
    let mut ahead_since: Option<(Instant, u32)> = None;
    let send_request = |start: u32, end: u32| {
        encode_net_message_frame(
            &NetMessage::SyncRequest(SyncRequestMessage {
                start_block: start,
                end_block: end,
            }),
            max_frame_bytes,
        )
    };
    loop {
        tokio::select! {
            () = control.inner.sync_notify.notified() => {}
            () = tokio::time::sleep(INBOUND_SYNC_TICK) => {}
            () = consensus_tx.closed() => break,
        }
        if control.is_closing() {
            break;
        }
        let now = Instant::now();
        let head = provider.head_info().head_block_num;
        let peer_head = control.inner.peer_head.load(Ordering::Acquire);
        let received = control.inner.received_hi.load(Ordering::Acquire);
        let delivered = control.inner.delivered_hi.load(Ordering::Acquire);
        // Progress is a higher block delivered by this connection, like Spring's per-connection
        // `sync_wait`, not our head moving: a source that claims a high head and never serves
        // must not keep the sync role while the chain advances through other peers. A block
        // counts when it arrives (Spring resets `sync_wait` on receipt) and while blocks it
        // sent are still queued or being applied here: our own backlog is not the source
        // stalling.
        let mut progressed = false;
        if received > last_received {
            last_received = received;
            progressed = true;
        }
        if delivered > last_delivered {
            last_delivered = delivered;
            progressed = true;
        }
        if progressed || (requested_end > head && queued.any()) {
            last_progress = now;
            registry.note_inbound_sync_progress(conn_id, now);
        }
        if peer_head <= head {
            requested_end = 0;
            control.set_sync_requested_end(requested_end);
            ahead_since = None;
            registry.release_inbound_sync(conn_id);
            continue;
        }
        if requested_end > head {
            // A range is outstanding.
            if now.saturating_duration_since(last_progress) >= SYNC_RESPONSE_TIMEOUT {
                registry.inbound_sync_stalls.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    "P2P    inbound peer {peer_addr} delivered nothing for {}s of sync range up to #{requested_end} (head #{head}); cancelling it and closing the connection so another peer takes over",
                    SYNC_RESPONSE_TIMEOUT.as_secs()
                );
                // Spring `sync_timeout`: `sync_reassign_fetch` cancels the range
                // (`cancel_sync` sends `sync_request(0, 0)`) and hands it to another peer, then
                // `close(true)` drops the connection without a `go_away_message`. Closing is
                // what removes its LIB from `sync_known_fork_db_root_num`; merely stepping
                // aside would leave a peer that advertises a high LIB and never serves holding
                // this node in LIB catch-up, with no vote relay, while it stays connected.
                if let Some(frame) = send_request(0, 0)
                    && consensus_tx.send(frame).await.is_err()
                {
                    break;
                }
                requested_end = 0;
                control.set_sync_requested_end(requested_end);
                registry.release_inbound_sync(conn_id);
                registry.note_peer_fork_db_root(conn_id, None);
                control.close_sync_timeout();
                break;
            }
            if received >= requested_end && peer_head > requested_end {
                // The whole range arrived: ask for the next chunk while it is being applied.
                let start = requested_end.saturating_add(1);
                let end = peer_head.min(start.saturating_add(batch - 1));
                let Some(frame) = send_request(start, end) else {
                    continue;
                };
                // Before the request goes out, so its first blocks are already solicited.
                control.set_sync_requested_end(end);
                if consensus_tx.send(frame).await.is_err() {
                    break;
                }
                registry
                    .inbound_sync_requests
                    .fetch_add(1, Ordering::Relaxed);
                requested_end = end;
            }
            continue;
        }
        requested_end = 0;
        control.set_sync_requested_end(requested_end);
        if peer_head - head <= INBOUND_SYNC_LIVE_MARGIN {
            match ahead_since {
                Some((since, at_head))
                    if at_head == head
                        && now.saturating_duration_since(since) >= INBOUND_SYNC_PATIENCE => {}
                Some((_, at_head)) if at_head == head => continue,
                _ => {
                    ahead_since = Some((now, head));
                    continue;
                }
            }
        }
        if !registry.try_acquire_inbound_sync(conn_id, now) {
            continue;
        }
        let start = head.saturating_add(1);
        let end = peer_head.min(start.saturating_add(batch - 1));
        let Some(frame) = send_request(start, end) else {
            continue;
        };
        tracing::info!(
            "P2P    inbound peer {peer_addr} is ahead (#{peer_head} vs our head #{head}); requesting blocks #{start}..=#{end}"
        );
        control.set_sync_requested_end(end);
        if consensus_tx.send(frame).await.is_err() {
            break;
        }
        registry
            .inbound_sync_requests
            .fetch_add(1, Ordering::Relaxed);
        requested_end = end;
        last_progress = now;
        ahead_since = None;
    }
    control.set_sync_requested_end(0);
    registry.release_inbound_sync(conn_id);
}

/// Blocks a connection has in our inbound pipeline, read from its share of the block budget
/// (PRR-050): every queued or in-flight block holds part of the share until the chain writer
/// replied for it.
#[derive(Clone)]
struct QueuedPeerBlocks {
    share: Arc<Semaphore>,
    capacity: usize,
}

impl QueuedPeerBlocks {
    /// `true` while at least one block from the connection is reserved, queued or being
    /// applied.
    fn any(&self) -> bool {
        self.share.available_permits() < self.capacity
    }
}

/// Spawns [`run_inbound_sync_driver`] for handshaked inbound connection `id`.
#[allow(clippy::too_many_arguments)]
fn spawn_inbound_sync_driver(
    id: u64,
    peer_addr: SocketAddr,
    control: &InboundPeerControl,
    provider: &Arc<dyn BlockProvider>,
    registry: &Arc<PeerRegistry>,
    consensus_tx: &PeerQueue,
    queued: &QueuedPeerBlocks,
    config: &P2pServerConfig,
) -> JoinHandle<()> {
    tokio::spawn(run_inbound_sync_driver(
        id,
        peer_addr,
        control.clone(),
        Arc::clone(provider),
        Arc::clone(registry),
        consensus_tx.clone(),
        queued.clone(),
        config.max_sync_batch_blocks,
        config.max_frame_bytes,
    ))
}

struct InboundPrelude<'a> {
    reader: &'a mut FrameReader,
    tx: &'a PeerQueue,
}
impl bp::PreludeIo for InboundPrelude<'_> {
    async fn read(&mut self, timeout: Duration) -> anyhow::Result<Vec<u8>> {
        Ok(self.reader.next_frame(timeout, timeout).await?)
    }
    async fn write(&mut self, frame: Vec<u8>, _timeout: Duration) -> anyhow::Result<()> {
        self.tx
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("BP peer disconnected"))
    }
}
#[allow(clippy::too_many_arguments)]
async fn handle_peer_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    // Held for the life of the connection; `penalize` starts the host's cooldown.
    host_slot: crate::p2p_admission::HostSlot,
    config: Arc<P2pServerConfig>,
    provider: Arc<dyn BlockProvider>,
    registry: Arc<PeerRegistry>,
    event_tx: mpsc::Sender<InboundP2pEvent>,
    budget: Arc<InboundBudget>,
    preauth: Arc<bp::PreauthBudget>,
    mut preauth_slot: Option<bp::Permit>,
    established_slots: Arc<Semaphore>,
    mut established_slot: Option<OwnedSemaphorePermit>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    // This connection's share of the inbound byte budget (PRR-050).
    let peer_share = budget.new_peer_share();
    let queued_blocks = QueuedPeerBlocks {
        share: Arc::clone(&peer_share),
        capacity: budget.peer_bytes,
    };
    let vote_share = budget.new_vote_share();
    let tx_share = budget.new_tx_share();
    let (reader, mut writer) = stream.into_split();
    // Cancel-safe: the read loop below races frame reads against other events.
    // Raised to `max_frame_bytes` once the handshake is accepted.
    let initial_ceiling = config.max_frame_bytes.min(PRE_HANDSHAKE_MAX_FRAME_BYTES);
    let mut reader = FrameReader::new(reader, initial_ceiling);
    // PRR-049: byte-weighted priority queues.
    let (consensus_tx, mut consensus_rx) = PeerQueue::channel(
        config.consensus_outbound_queue,
        config.consensus_outbound_queue_bytes,
    );
    let (tx_out_tx, mut tx_out_rx) =
        PeerQueue::channel(config.tx_outbound_queue, config.tx_outbound_queue_bytes);
    let (sync_tx, mut sync_rx) =
        PeerQueue::channel(DEFAULT_PEER_SYNC_QUEUE, DEFAULT_PEER_SYNC_QUEUE_BYTES);
    let mut pending_tx_out = Some(tx_out_tx);
    // The runtime's verdicts on this connection's blocks (PRR-047).
    let (peer_control, mut close_rx) = InboundPeerControl::with_close_receiver();
    peer_control.set_host_penalty(host_slot.penalty());
    // Blocks served for the peer's `sync_request_message` / `request_message` (PRR-049).
    let sync_server = PeerSyncServer::spawn(
        Arc::clone(&provider),
        sync_tx,
        config.max_frame_bytes,
        peer_control.clone(),
        config.node_id,
    );

    let write_timeout = config.io_timeout;
    let keepalive_interval = config.keepalive_interval.max(Duration::from_millis(1));
    // Keepalive pings start once the peer completed its handshake.
    let handshaked = Arc::new(AtomicBool::new(false));
    let writer_handshaked = Arc::clone(&handshaked);
    // Biased priority drain: consensus & control frames (`SignedBlock`, Savanna `VoteMessage`,
    // `Handshake`, `Time`, `GoAway`) ALWAYS preempt blocks served for the peer's sync requests,
    // which preempt buffered `packed_transaction` frames. Once `consensus_rx` closes (connection
    // shutting down after draining any final `GoAway`), exit immediately without flushing stale
    // low-priority frames. A `time_message` ping goes out every keepalive interval, as Spring
    // does, so the peer's heartbeat check never closes a quiet but healthy connection.
    // Inbound TCP source ports are ephemeral. An operator may explicitly pin the
    // kernel-reported source IP of a dedicated producer peer. Handshake claims are ignored.
    let inbound_rtt = registry.topology_transport().and_then(|service| {
        let label = service.peer_label(&peer_addr.ip().to_canonical().to_string())?;
        Some((
            Arc::clone(service),
            label,
            Arc::new(PendingKeepalive::default()),
        ))
    });
    let writer_rtt = inbound_rtt.clone();
    let (mut topology, mut topology_out) = TopologySession::new(
        registry
            .topology_transport()
            .filter(|_| topology_transport::normal_session(&config.p2p_address))
            .cloned(),
    );
    let bp_service = registry
        .bp_transport()
        .filter(|_| config.bp_auth_mode != BpMode::Off)
        .cloned();
    let (mut bp_link, mut bp_output) = bp::Link::new(bp_service.clone());
    let bp_deadline = bp_service
        .as_ref()
        .map(|s| tokio::time::Instant::now() + s.timeout());
    let mut prefetched = None;
    let (auth_closed, mut writer_auth_closed) = watch::channel(false);
    let local_node_id = config.node_id;
    let writer_control = peer_control.clone();
    let mut writer_task = tokio::spawn(async move {
        let mut tx_open = true;
        let mut sync_open = true;
        let mut keepalive = tokio::time::interval(keepalive_interval);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        loop {
            let frame = tokio::select! {
                biased;
                _ = writer_auth_closed.changed() => {
                    if let Some(frame) = encode_net_message_frame(
                        &NetMessage::GoAway(GoAwayMessage{reason:GoAwayReason::Authentication,node_id:local_node_id}),
                        DEFAULT_MAX_FRAME_BYTES,
                    ) {
                        let _ = write_frame_timed(&mut writer, &frame, Duration::from_millis(250)).await;
                    }
                    break;
                }
                maybe_consensus = consensus_rx.recv() => {
                    match maybe_consensus {
                        Some(frame) if !writer_control.allows_consensus_frame(frame.as_bytes()) => continue,
                        Some(frame) => frame,
                        None => break,
                    }
                }
                maybe_sync = sync_rx.recv(), if sync_open => {
                    match maybe_sync {
                        Some(frame) => frame,
                        None => {
                            sync_open = false;
                            continue;
                        }
                    }
                }
                maybe_tx = tx_out_rx.recv(), if tx_open => {
                    match maybe_tx {
                        Some(frame) => frame,
                        None => {
                            tx_open = false;
                            continue;
                        }
                    }
                }
                _ = keepalive.tick() => {
                    if !writer_handshaked.load(Ordering::Acquire) {
                        continue;
                    }
                    let ts = now_ns();
                    if let Some((service, label, pending)) = &writer_rtt
                        && pending.begin(ts) {
                        service.keepalive_missed(*label);
                    }
                    let ping = NetMessage::Time(TimeMessage { org: 0, rec: 0, xmt: ts, dst: 0 });
                    match encode_net_message_frame(&ping, DEFAULT_MAX_FRAME_BYTES) {
                        Some(frame) => OutFrame::from(frame),
                        None => continue,
                    }
                }
                frame = bp_output.next_frame() => {
                    if write_frame_timed(&mut writer, &frame, write_timeout).await.is_err() { break; }
                    continue;
                }
                frame = topology_out.next_frame() => {
                    if !bp_output.allows_ordinary_frame(&frame.bytes) {continue;}
                    if write_frame_timed(&mut writer, &frame.bytes, write_timeout).await.is_err() { break; }
                    continue;
                }
            };

            if !bp_output.allows_ordinary_frame(frame.as_bytes()) {
                continue;
            }
            // The frame (and its queue charge) is released once written.
            if write_frame_timed(&mut writer, frame.as_bytes(), write_timeout)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let mut bucket = (config.max_messages_per_sec_per_peer > 0)
        .then(|| TokenBucket::new(config.max_messages_per_sec_per_peer));
    // Highest solicited sync block exempted from `bucket` so far.
    let mut last_solicited_block: u32 = 0;
    let mut peer_id: Option<u64> = None;
    let mut peer_node_id: Option<Checksum256> = None;
    let mut handshake_gen: i16 = 0;
    // Head id and time of the last handshake we sent, for Spring's `populate_handshake`
    // throttle on handshakes answering a re-handshake.
    let mut last_handshake_sent: Option<(Checksum256, Instant)> = None;
    // Requests blocks from this peer while it is ahead of us (PRR-048).
    let mut sync_driver: Option<JoinHandle<()>> = None;

    loop {
        // Before the handshake: the handshake timeout. After it: the heartbeat timeout
        // (PRR-048). Spring peers send a `time_message` every keepalive interval, so a
        // handshaked connection that stays silent this long is dead or squatting a `node_id`.
        let header_timeout = if peer_id.is_none() {
            config.io_timeout
        } else {
            config.idle_timeout
        };

        let payload = if let Some(raw) = prefetched.take() {
            raw
        } else {
            tokio::select! {
                _ = bp_link.revoked() => { auth_closed.send_replace(true); break; }
                _ = bp::wait_for_deadline(bp_deadline), if preauth_slot.is_some() => break,
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                _ = consensus_tx.closed() => {
                    // Writer task exited due to write timeout or broken pipe; tear down and
                    // release the peer's `node_id` and connection slot immediately.
                    break;
                }
                changed = close_rx.changed() => {
                    // The runtime rejected this peer's blocks (PRR-047): an invalid block, or too
                    // many unusable ones in a row; or its votes (PRR-046): an invalid signature, an
                    // unknown finalizer key, or too many queued votes. Spring (`rejected_block` /
                    // `on_voted` -> `close()`) closes the socket without a `go_away_message`, so
                    // the remote redials after its connector period; `go_away(unlinkable|validation)`
                    // would stop a Spring peer from ever redialing. The runtime already logged the
                    // reason.
                    let reason = if changed.is_ok() { *close_rx.borrow_and_update() } else { None };
                    if let Some(reason) = reason {
                        match peer_control.close_cause() {
                            PeerCloseCause::DuplicateEvicted => {
                                // PRR-048: a configured outbound session to this `node_id` took
                                // over (already counted and logged by the registry). Spring
                                // redials after `go_away(duplicate)` and is told again if needed.
                                send_go_away_best_effort(
                                    &consensus_tx,
                                    GoAwayReason::Duplicate,
                                    config.node_id,
                                    config.max_frame_bytes,
                                    config.io_timeout,
                                )
                                .await;
                            }
                            // PRR-049: already counted and logged by the broadcaster.
                            PeerCloseCause::ConsensusLag => {}
                            // PRR-049: the sync serving task already sent `go_away(benign_other)`
                            // after the blocks it could serve, and logged why.
                            PeerCloseCause::SyncUnavailable => {}
                            // The sync driver already counted and logged the stall and queued the
                            // range cancel (Spring `sync_timeout` -> `close(true)`, no go_away).
                            // It advertised blocks it did not serve. Closing alone would let
                            // it reconnect at once and hold the sync slot again, so the verdict
                            // also started its host's cooldown (`close_with`).
                            PeerCloseCause::SyncTimeout => {}
                            // The verdict already started the host's cooldown (`close_with`).
                            PeerCloseCause::Misbehavior | PeerCloseCause::InvalidRequest => {
                                registry.record_misbehavior_disconnect();
                                tracing::debug!(
                                    "P2P    closing inbound connection {peer_addr} without go_away ({reason:?})"
                                );
                            }
                        }
                        break;
                    }
                    continue;
                }
                () = peer_control.handshake_requested(), if peer_id.is_some() => {
                    // Refresh our head and LIB after a rejection or a sync range.
                    handshake_gen = handshake_gen.saturating_add(1);
                    let reply = build_server_handshake(&config, provider.as_ref(), handshake_gen);
                    peer_control.note_advertised_head(reply.fork_db_head_num);
                    last_handshake_sent = Some((reply.fork_db_head_id, Instant::now()));
                    if let Some(frame) = encode_net_message_frame(
                        &NetMessage::Handshake(Box::new(reply)),
                        config.max_frame_bytes,
                    ) && consensus_tx.send(frame).await.is_err()
                    {
                        break;
                    }
                    continue;
                }
                res = reader.next_frame(header_timeout, config.io_timeout) => {
                    match res {
                        Ok(p) => p,
                        Err(P2pError::FrameTooLarge { .. }) => {
                            // Spring ("incoming message length unexpected") closes without a
                            // `go_away_message`; `go_away(fatal_other)` would stop a Spring peer
                            // from ever redialing us.
                            host_slot.penalize();
                            if peer_id.is_none() {
                                registry.record_unauthenticated_frame_rejected();
                            }
                            break;
                        }
                        Err(P2pError::Timeout(_)) if peer_id.is_some() => {
                            // Spring `check_heartbeat` closes an incoming connection without a
                            // `go_away_message` once nothing arrived for the heartbeat timeout.
                            registry.record_idle_timeout();
                            tracing::info!(
                                "P2P    inbound peer {peer_addr} sent nothing for {}s after its handshake; closing (heartbeat timeout)",
                                config.idle_timeout.as_secs()
                            );
                            break;
                        }
                        Err(_) => break,
                    }
                }
            }
        };

        // The tag is read the way `decode_payload` reads it (a `varuint32`), so a non-canonical
        // tag encoding cannot slip a `signed_block` past the checks below.
        let peeked = NetMessage::peek_payload_tag(&payload);
        let tag = peeked.map(|(t, _)| t);
        // The body starts after the tag as it was actually encoded (a non-canonical tag is
        // longer than one byte), never at a fixed offset.
        let tag_len = peeked.map_or(0, |(_, len)| len);
        let receipt_us = if matches!(tag, Some(7 | 9)) && registry.topology_transport().is_some() {
            Some(now_ns() / 1_000)
        } else {
            None
        };

        // Blocks of the sync range we asked this peer for are not rate limited (Spring has no
        // per-peer message limit, and our own apply rate may exceed it while syncing); each
        // block number of the range is exempt once, in increasing order, so a peer cannot use
        // the exemption to replay frames.
        let solicited = (tag == Some(7) && peer_id.is_some())
            .then(|| signed_block_frame_num(&payload, tag_len))
            .flatten()
            .filter(|&num| num > last_solicited_block && peer_control.is_solicited_sync_block(num));
        if let Some(num) = solicited {
            last_solicited_block = num;
            // Spring `sync_recv_block`: a block of the range arriving resets the stall timer.
            peer_control.note_sync_block_received(num);
        } else if let Some(b) = bucket.as_mut()
            && !b.allow()
        {
            // Spring has no per-peer message limit, so an honest peer relaying a busy chain can
            // exceed this one. Closing it made it redial at once and loop. Slow it down instead:
            // drop its transactions unexecuted, as Spring drops transactions it has no room for,
            // and make its other messages wait for the bucket. While one waits, nothing more is
            // read from this peer (TCP backpressure); the wait is at most one refill interval.
            // A connection that has not completed its handshake is still closed.
            if peer_id.is_none() {
                send_go_away_best_effort(
                    &consensus_tx,
                    GoAwayReason::BenignOther,
                    config.node_id,
                    config.max_frame_bytes,
                    config.io_timeout,
                )
                .await;
                break;
            }
            if tag == Some(8) {
                registry.record_inbound_trx_dropped_rate_limit();
                continue;
            }
            registry.record_inbound_rate_limit_wait();
            b.take().await;
        }

        // Before a valid handshake only `handshake` (0), `go_away` (2) and `time` (3) are
        // accepted. Reject anything else without decoding it, with the same
        // `go_away(authentication)` a decoded pre-handshake message gets (PRR-050): otherwise an
        // unauthenticated connection could make the listener decode a maximum-size dense block
        // outside the byte budget and the decode-slot limit below. A payload too short to hold
        // a tag falls through and fails to decode at once.
        if peer_id.is_none() && tag.is_some_and(|t| !matches!(t, 0 | 2 | 3)) {
            registry.record_unauthenticated_frame_rejected();
            host_slot.penalize();
            send_go_away_best_effort(
                &consensus_tx,
                GoAwayReason::Authentication,
                config.node_id,
                config.max_frame_bytes,
                config.io_timeout,
            )
            .await;
            break;
        }

        // Every report pays the ordinary peer message charge above. Negotiated
        // sessions additionally apply their independent topology-specific bucket.
        let stale_authority = bp_link.suppress_during_sync(tag);
        if (tag == Some(8) && bp_link.blocks_only()) || (stale_authority && tag != Some(15)) {
            continue;
        }
        if tag == Some(16) {
            if bp_link.receive(&payload).is_err() {
                host_slot.penalize();
                registry.record_misbehavior_disconnect();
                break;
            }
            continue;
        }
        if tag == Some(15) {
            // A report on a link whose BP authority is not current is checked like any other
            // and then dropped instead of delivered, so a bad one still counts.
            if !topology.receive(&payload, !stale_authority) {
                // Unnegotiated, oversized or malformed. A report over the rate budget is
                // dropped without closing and is not a strike.
                host_slot.penalize();
                registry.record_misbehavior_disconnect();
                break;
            }
            continue;
        }

        // Like Spring `connection::process_next_block_message`, look at the block header alone
        // first: a block at or below our LIB ("received block less than froot") or one the
        // chain already has (`dispatcher.have_block`) is skipped without decoding its body,
        // reserving any budget or taking a decode slot, and without penalty. Otherwise a peer
        // could pin the block budget and every decode slot with maximum-size frames under a
        // stale or copied header that the runtime would only discard after the full decode. A
        // header that does not decode falls through: the full decode below fails and closes.
        if tag == Some(7)
            && let Some((block_id, block_num)) =
                crate::p2p::peek_signed_block_header(payload.get(tag_len..).unwrap_or_default())
        {
            if block_num <= provider.head_info().lib_block_num {
                continue;
            }
            if provider.knows_block_id(&block_id) {
                // Already validated: it counts as delivered for inbound sync, as Spring's
                // `sync_recv_block` does for a block it already has (PRR-048).
                peer_control.note_block_validated(block_num);
                registry.record_peer_block_duplicate_skipped();
                continue;
            }
        }

        // Decoding a `signed_block` amplifies it several times over (PRR-050). Before decoding,
        // reserve the worst-case decoded weight from this peer's share and the shared budget
        // (waiting here, without reading the socket, is the backpressure), then decode under a
        // listener-wide concurrency slot, and give back the excess once the real size is known.
        //
        // The bound is clamped to the connection's share: with the default share a block frame
        // of roughly 2 MiB or more already reserves all of it, so a connection has at most one such block decoded
        // or queued at a time until the runtime consumes it. Real blocks are far smaller.
        let mut block_reservation = None;
        let mut block_decode_slot = None;
        if tag == Some(7) {
            // Unreachable without a handshake (rejected above); kept explicit for clarity.
            debug_assert!(peer_id.is_some());
            let Some(Some(reservation)) = until_connection_closed(
                reserve_inbound_bytes(
                    &budget,
                    &peer_share,
                    &registry,
                    signed_block_event_weight_bound(payload.len()),
                ),
                &mut shutdown_rx,
                &consensus_tx,
            )
            .await
            else {
                break;
            };
            block_reservation = Some(reservation);
            match until_connection_closed(
                Arc::clone(&budget.block_decodes).acquire_owned(),
                &mut shutdown_rx,
                &consensus_tx,
            )
            .await
            {
                Some(Ok(slot)) => block_decode_slot = Some(slot),
                _ => break,
            }
        }
        if tag == Some(7) {
            registry.record_inbound_block_decode();
        }

        let msg = match NetMessage::decode_payload(&payload) {
            Ok(m) => m,
            // Spring `process_next_message` closes on an unpack failure without a
            // `go_away_message` (a `fatal_other` one would stop a Spring peer from redialing).
            Err(_) => break,
        };

        match msg {
            NetMessage::Handshake(hs) => {
                if hs.chain_id != config.chain_id {
                    send_go_away_best_effort(
                        &consensus_tx,
                        GoAwayReason::WrongChain,
                        config.node_id,
                        config.max_frame_bytes,
                        config.io_timeout,
                    )
                    .await;
                    break;
                }
                if hs.node_id == config.node_id {
                    send_go_away_best_effort(
                        &consensus_tx,
                        GoAwayReason::SelfConnect,
                        config.node_id,
                        config.max_frame_bytes,
                        config.io_timeout,
                    )
                    .await;
                    break;
                }
                if !handshake_is_valid(&hs) {
                    // Spring `handle_message(handshake_message)`: `!is_valid(msg)` ->
                    // `go_away(fatal_other)`, then close. Checked on every handshake, first or
                    // later, before anything (in particular its LIB) is recorded.
                    registry.record_invalid_handshake();
                    tracing::warn!(
                        "P2P    inbound peer {peer_addr} sent an invalid handshake (fork_db_root #{} above fork_db_head #{}); closing with go_away(fatal_other)",
                        hs.fork_db_root_num,
                        hs.fork_db_head_num
                    );
                    send_go_away_best_effort(
                        &consensus_tx,
                        GoAwayReason::FatalOther,
                        config.node_id,
                        config.max_frame_bytes,
                        config.io_timeout,
                    )
                    .await;
                    break;
                }

                if let Some(id) = peer_id {
                    if !bp_link.rehandshake(&hs) {
                        auth_closed.send_replace(true);
                        break;
                    }
                    if peer_node_id != Some(hs.node_id) {
                        let new_policy = config.resolve_peer_gossip_policy(
                            peer_addr,
                            hs.node_id,
                            &hs.p2p_address,
                        );
                        if !registry.rebind_inbound_node(id, hs.node_id, new_policy, config.node_id)
                        {
                            send_go_away_best_effort(
                                &consensus_tx,
                                GoAwayReason::Duplicate,
                                config.node_id,
                                config.max_frame_bytes,
                                config.io_timeout,
                            )
                            .await;
                            break;
                        }
                        peer_node_id = Some(hs.node_id);
                    } else if hs.p2p_address.contains(":blk") {
                        // Tighten tx suppression if the peer switches to `:blk` on re-handshake
                        // without clobbering dynamic `set_peer_gossip_policy` overrides.
                        registry.tighten_tx_suppression(id);
                    }
                    topology.negotiate(id, &hs).await;
                    peer_control.set_peer_head(hs.fork_db_head_num);
                    // A re-handshake may switch the connection between transaction-only and
                    // blocks: start or stop syncing from it, serving its block requests and
                    // sending it blocks and votes.
                    let blocks = !is_transactions_only_address(&hs.p2p_address);
                    sync_server.set_blocks_connection(blocks);
                    sync_server.set_peer_fork_db_root(hs.fork_db_root_num);
                    registry.set_blocks_connection(id, blocks);
                    registry.note_peer_fork_db_root(id, blocks.then_some(hs.fork_db_root_num));
                    if !blocks && let Some(driver) = sync_driver.take() {
                        driver.abort();
                        if registry.release_inbound_sync(id)
                            && let Some(frame) = encode_net_message_frame(
                                &NetMessage::SyncRequest(SyncRequestMessage {
                                    start_block: 0,
                                    end_block: 0,
                                }),
                                config.max_frame_bytes,
                            )
                            && consensus_tx.send(frame).await.is_err()
                        {
                            break;
                        }
                    } else if blocks && sync_driver.is_none() && config.sync_from_inbound_peers {
                        sync_driver = Some(spawn_inbound_sync_driver(
                            id,
                            peer_addr,
                            &peer_control,
                            &provider,
                            &registry,
                            &consensus_tx,
                            &queued_blocks,
                            &config,
                        ));
                    }
                    // Spring answers a later handshake as `sync_manager::recv_handshake` decides
                    // (see `rehandshake_reply`): its own handshake only when it is behind the
                    // peer's LIB (case 1), throttled like `populate_handshake` (answering every
                    // one makes an endless handshake loop with a Spring peer that is
                    // LIB-syncing), and a `notice_message` when the peer is behind us (cases 2
                    // and 4), which a peer LIB-syncing from us needs to learn its next target.
                    let reply = if blocks {
                        rehandshake_reply(
                            provider.head_info(),
                            &hs,
                            provider.earliest_available_block_num(),
                            min_blocks_distance(config.keepalive_interval),
                            last_handshake_sent,
                            Instant::now(),
                            async { sync_server.block_on_fork(&hs.fork_db_head_id).await.0 },
                        )
                        .await
                    } else {
                        RehandshakeReply::Nothing
                    };
                    let messages = match reply {
                        RehandshakeReply::Nothing => Vec::new(),
                        RehandshakeReply::Handshake => {
                            handshake_gen = handshake_gen.saturating_add(1);
                            let reply =
                                build_server_handshake(&config, provider.as_ref(), handshake_gen);
                            peer_control.note_advertised_head(reply.fork_db_head_num);
                            last_handshake_sent = Some((reply.fork_db_head_id, Instant::now()));
                            vec![NetMessage::Handshake(Box::new(reply))]
                        }
                        reply @ (RehandshakeReply::Notice(..) | RehandshakeReply::Request(_)) => {
                            reply.into_sync_messages()
                        }
                    };
                    let mut send_failed = false;
                    for msg in &messages {
                        if let Some(frame) = encode_net_message_frame(msg, config.max_frame_bytes)
                            && consensus_tx.send(frame).await.is_err()
                        {
                            send_failed = true;
                            break;
                        }
                    }
                    if send_failed {
                        break;
                    }
                } else {
                    // A capability-advertising candidate must prove its identity before
                    // requesting migration overlap. Ordinary Spring keeps its duplicate check
                    // before the first handshake reply.
                    let defer_claim = config.bp_auth_mode != BpMode::Off && bp::supports(&hs);
                    let id = if defer_claim {
                        registry.allocate_session_id()
                    } else if let Some(id) =
                        registry.reserve_inbound_node(hs.node_id, config.node_id, &peer_control)
                    {
                        id
                    } else {
                        send_go_away_best_effort(
                            &consensus_tx,
                            GoAwayReason::Duplicate,
                            config.node_id,
                            config.max_frame_bytes,
                            config.io_timeout,
                        )
                        .await;
                        break;
                    };
                    peer_id = Some(id);
                    peer_node_id = Some(hs.node_id);

                    // Enqueue the server handshake reply BEFORE activating broadcast dispatch
                    // into `registry.peers`, guaranteeing `Handshake` is always the first wire
                    // frame delivered to this peer.
                    handshake_gen = handshake_gen.saturating_add(1);
                    let reply = build_server_handshake(&config, provider.as_ref(), handshake_gen);
                    peer_control.note_advertised_head(reply.fork_db_head_num);
                    last_handshake_sent = Some((reply.fork_db_head_id, Instant::now()));
                    if let Some(frame) = encode_net_message_frame(
                        &NetMessage::Handshake(Box::new(reply)),
                        config.max_frame_bytes,
                    ) && consensus_tx.send(frame).await.is_err()
                    {
                        break;
                    }

                    // The handshake is accepted, so the ordinary frame limit applies from
                    // here. `required` mode keeps the prelude ceiling until the peer has
                    // authenticated; in `prefer` mode a peer may answer the prelude with an
                    // ordinary frame of any size, which is handed back to the session.
                    if config.bp_auth_mode != BpMode::Required {
                        reader.max_frame_bytes = config.max_frame_bytes;
                    }

                    if config.bp_auth_mode != BpMode::Off {
                        if bp::supports(&hs) && preauth_slot.is_none() {
                            preauth_slot = preauth.admit(peer_addr.ip());
                            if preauth_slot.is_none() {
                                registry.record_bp_preauth_refused();
                                break;
                            }
                        }
                        let mut io = InboundPrelude {
                            reader: &mut reader,
                            tx: &consensus_tx,
                        };
                        let auth = bp_link.authenticate(
                            &mut io,
                            config.bp_auth_mode,
                            crate::bp_peering::auth::AuthRole::Listener,
                            config.chain_id,
                            config.node_id,
                            &hs,
                            id,
                            None,
                            None,
                        );
                        let result = if config.bp_auth_mode == BpMode::Required {
                            tokio::time::timeout_at(
                                bp_deadline.expect("configured BP service"),
                                auth,
                            )
                            .await
                            .map_err(anyhow::Error::from)
                            .and_then(|r| r)
                        } else {
                            auth.await
                        };
                        match result {
                            Ok(ordinary) => {
                                // Set only by a verified proof; a `prefer` session that fell
                                // back to an ordinary one has none.
                                if bp_link.producer().is_some() {
                                    preauth.mark_authenticated(peer_addr.ip());
                                }
                                prefetched = ordinary;
                            }
                            Err(err) => {
                                // The pre-authentication permit is kept until this task ends,
                                // so the connection stays counted while it is torn down.
                                if bp::is_auth_misbehavior(&err) {
                                    host_slot.penalize();
                                }
                                send_go_away_best_effort(
                                    &consensus_tx,
                                    GoAwayReason::Authentication,
                                    config.node_id,
                                    config.max_frame_bytes,
                                    config.io_timeout,
                                )
                                .await;
                                break;
                            }
                        }
                    }
                    if defer_claim
                        && !registry.claim_node_with_bp(
                            id,
                            hs.node_id,
                            false,
                            Some(config.node_id),
                            Some(peer_control.clone()),
                            bp_link.producer(),
                            true,
                        )
                    {
                        send_go_away_best_effort(
                            &consensus_tx,
                            GoAwayReason::Duplicate,
                            config.node_id,
                            config.max_frame_bytes,
                            config.io_timeout,
                        )
                        .await;
                        break;
                    }
                    if established_slot.is_none() {
                        let Ok(slot) = Arc::clone(&established_slots).try_acquire_owned() else {
                            break;
                        };
                        established_slot = Some(slot);
                    }
                    // Released only now that the connection holds an established permit: at
                    // no point is it counted by neither budget.
                    drop(preauth_slot.take());
                    reader.max_frame_bytes = config.max_frame_bytes;
                    // Optional prelude interruption keeps partial bytes in FrameReader.
                    reader.deadline = None;
                    let mut policy =
                        config.resolve_peer_gossip_policy(peer_addr, hs.node_id, &hs.p2p_address);
                    policy.suppress_tx_gossip |= bp_link.blocks_only();
                    // Spring never syncs from a transaction-only (`:trx`) connection, ignores
                    // its `sync_request_message`s and sends it no blocks or votes
                    // (`is_blocks_connection`).
                    let blocks = !is_transactions_only_address(&hs.p2p_address);
                    peer_control.set_peer_head(hs.fork_db_head_num);
                    if let Some(tx_sender) = pending_tx_out.take() {
                        registry.activate_inbound_peer(
                            id,
                            peer_addr,
                            hs.node_id,
                            consensus_tx.clone(),
                            tx_sender,
                            policy,
                            peer_control.clone(),
                            blocks,
                        );
                    }
                    handshaked.store(true, Ordering::Release);
                    sync_server.set_blocks_connection(blocks);
                    sync_server.set_peer_fork_db_root(hs.fork_db_root_num);
                    registry.note_peer_fork_db_root(id, blocks.then_some(hs.fork_db_root_num));
                    // Spring `sync_manager::recv_handshake` runs on the first handshake too,
                    // right after `send_handshake`: a peer behind us (every current Spring peer
                    // is above `proto_version_t::base`) gets the case 2 `last_irr_catch_up` or
                    // case 4 `catch_up` notice now, after our handshake. Spring only starts LIB
                    // catch-up from us on that notice. A case 1 handshake reply is moot: ours
                    // was just sent.
                    if blocks {
                        let messages = rehandshake_reply(
                            provider.head_info(),
                            &hs,
                            provider.earliest_available_block_num(),
                            min_blocks_distance(config.keepalive_interval),
                            last_handshake_sent,
                            Instant::now(),
                            async { sync_server.block_on_fork(&hs.fork_db_head_id).await.0 },
                        )
                        .await
                        .into_sync_messages();
                        let mut send_failed = false;
                        for msg in &messages {
                            if let Some(frame) =
                                encode_net_message_frame(msg, config.max_frame_bytes)
                                && consensus_tx.send(frame).await.is_err()
                            {
                                send_failed = true;
                                break;
                            }
                        }
                        if send_failed {
                            break;
                        }
                    }
                    if config.sync_from_inbound_peers && blocks {
                        sync_driver = Some(spawn_inbound_sync_driver(
                            id,
                            peer_addr,
                            &peer_control,
                            &provider,
                            &registry,
                            &consensus_tx,
                            &queued_blocks,
                            &config,
                        ));
                    }
                    topology.negotiate(id, &hs).await;
                }
            }
            NetMessage::GoAway(_) => break,
            NetMessage::Time(tm) => {
                // Spring `net_plugin.cpp:3481,3503`: only reply to peer-initiated pings
                // (`org == 0 && xmt != 0`) so two peers never ping-pong endlessly.
                if tm.org == 0 && tm.xmt != 0 {
                    let ts = now_ns();
                    let reply = NetMessage::Time(TimeMessage {
                        org: tm.xmt,
                        rec: ts,
                        xmt: ts,
                        dst: 0,
                    });
                    if let Some(frame) = encode_net_message_frame(&reply, config.max_frame_bytes)
                        && consensus_tx.send(frame).await.is_err()
                    {
                        break;
                    }
                } else if let Some((service, label, pending)) = &inbound_rtt
                    && let Some(elapsed_us) = pending.finish(&tm)
                {
                    service.keepalive(*label, elapsed_us);
                }
            }
            _ if peer_id.is_none() => {
                // Reject non-control messages prior to a valid handshake. Frames with such tags
                // are already rejected before decoding (above); this arm stays as a backstop.
                send_go_away_best_effort(
                    &consensus_tx,
                    GoAwayReason::Authentication,
                    config.node_id,
                    config.max_frame_bytes,
                    config.io_timeout,
                )
                .await;
                break;
            }
            NetMessage::SyncRequest(sr) => sync_server.sync_request(sr),
            NetMessage::Request(req) => sync_server.request(&req).await,
            NetMessage::Notice(notice) => {
                if let Some(head) = notice_peer_head(&notice) {
                    peer_control.note_peer_ahead(head);
                }
            }
            NetMessage::SignedBlock(block) => {
                // Strip leading 1-byte variant tag `7` to preserve exact `SignedBlock` bytes.
                // Forward strictly to the node runtime for consensus/signature validation before
                // any outbound peer relay (never blindly amplify unvalidated blocks).
                // PRR-050: the block keeps its share of the inbound budget (raw + decoded bytes)
                // until the runtime has applied it, and is never dropped.
                drop(block_decode_slot.take());
                let Some(mut reservation) = block_reservation.take() else {
                    break; // unreachable: a handshaked tag-7 frame always reserves first
                };
                reservation
                    .shrink_to(budget.charge_for(signed_block_event_weight(payload.len(), &block)));
                let charge = reservation.into_charge();
                // PRR-048: the block counts as delivered for inbound sync only once the runtime
                // validated it (`InboundPeerControl::note_block_validated`), never on decode.
                // Store and relay the canonical encoding of what was decoded, never wire bytes
                // that used non-canonical encodings (Spring re-packs the block it unpacked).
                let raw_signed_block = match crate::p2p::canonical_signed_block_bytes(
                    payload.get(tag_len..).unwrap_or_default(),
                    &block,
                ) {
                    Ok((canonical, differed)) => {
                        if differed {
                            registry.record_noncanonical_block_frame();
                        }
                        canonical
                    }
                    // Not re-encodable: closed like an unpack failure, without a go_away.
                    Err(_) => break,
                };
                if let Some(us) = receipt_us {
                    provider.observe_block_arrival(
                        block.header.header.timestamp,
                        &raw_signed_block,
                        us,
                    );
                }
                drop(payload);
                let event = InboundP2pEvent::SignedBlock {
                    peer_addr,
                    raw_signed_block,
                    block,
                    charge,
                    peer: peer_control.clone(),
                };
                if !forward_inbound_event(&event_tx, event, &mut shutdown_rx, &consensus_tx).await {
                    break;
                }
            }
            NetMessage::PackedTransaction { .. } => {
                // Forward strictly to the node runtime for signature/auth/TaPoS validation before
                // any outbound peer relay. PRR-050: charged to the transaction sub-budget, never
                // the block budget, and dropped (counted) instead of waiting when it is used up,
                // so a transaction flood never holds up blocks or votes.
                let Some(charge) =
                    try_reserve_tx_charge(&budget, &tx_share, &registry, payload.len())
                else {
                    continue;
                };
                // The runtime decodes it and relays its canonical re-encoding.
                let raw_payload = payload.get(tag_len..).unwrap_or_default().to_vec();
                drop(payload);
                let event = InboundP2pEvent::PackedTransaction {
                    peer_addr,
                    raw_payload,
                    charge,
                };
                if !forward_inbound_event(&event_tx, event, &mut shutdown_rx, &consensus_tx).await {
                    break;
                }
            }
            NetMessage::Vote(vote) => {
                // Forward strictly to the node runtime for BLS12-381 vote verification (off the
                // chain writer, PRR-046) before any outbound peer relay.
                // PRR-050: votes have their own sub-budget, so a block reservation waiting on
                // the shared block budget never delays them.
                let Some(Some(charge)) = until_connection_closed(
                    reserve_vote_charge(&budget, &vote_share, &registry, vote_event_weight()),
                    &mut shutdown_rx,
                    &consensus_tx,
                )
                .await
                else {
                    break;
                };
                let event = InboundP2pEvent::Vote {
                    topology_received_us: receipt_us,
                    peer_addr,
                    vote,
                    charge,
                    peer: peer_control.clone(),
                };
                if !forward_inbound_event(&event_tx, event, &mut shutdown_rx, &consensus_tx).await {
                    break;
                }
            }
            NetMessage::PqVote(vote) => {
                // Forwarded to the listener's consumer, bounded by the PRR-050 vote budget. The
                // node runtime drops it there without touching the chain writer (PRR-046).
                let Some(Some(charge)) = until_connection_closed(
                    reserve_vote_charge(
                        &budget,
                        &vote_share,
                        &registry,
                        pq_vote_event_weight(payload.len()),
                    ),
                    &mut shutdown_rx,
                    &consensus_tx,
                )
                .await
                else {
                    break;
                };
                let event = InboundP2pEvent::PqVote {
                    peer_addr,
                    vote,
                    charge,
                    peer: peer_control.clone(),
                };
                if !forward_inbound_event(&event_tx, event, &mut shutdown_rx, &consensus_tx).await {
                    break;
                }
            }
            NetMessage::TopologyReport(_)
            | NetMessage::ChainSize(_)
            | NetMessage::BlockNack { .. }
            | NetMessage::BlockNotice { .. }
            | NetMessage::GossipBpPeers { .. }
            | NetMessage::TransactionNotice { .. } => {}
        }
    }

    if let Some(driver) = sync_driver {
        driver.abort();
    }
    drop(sync_server);
    drop(bp_link);
    if let Some(id) = peer_id {
        registry.unregister(id);
    }
    drop(pending_tx_out);
    drop(consensus_tx);
    if peer_control.is_closing()
        && matches!(
            peer_control.close_cause(),
            PeerCloseCause::ConsensusLag
                | PeerCloseCause::Misbehavior
                | PeerCloseCause::InvalidRequest
        )
    {
        // A peer we drop for lagging or misbehaving gets nothing more (Spring closes the
        // socket at once): do not drain up to a full consensus queue to it first. Only the
        // causes that end with a `go_away_message` let the writer flush.
        writer_task.abort();
    }
    if *auth_closed.borrow() {
        if tokio::time::timeout(Duration::from_millis(500), &mut writer_task)
            .await
            .is_err()
        {
            writer_task.abort();
            let _ = writer_task.await;
        }
    } else {
        let _ = writer_task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::P2pClient;

    /// Next message from `client`, past the `notice_message` / `request_message` a listener
    /// sends right after its handshake to a peer behind it (Spring `recv_handshake`).
    async fn recv_past_sync_notices(
        client: &mut P2pClient,
        timeout: Duration,
    ) -> Result<NetMessage, P2pError> {
        loop {
            match client.recv_message(timeout).await? {
                NetMessage::Notice(_) | NetMessage::Request(_) => {}
                msg => return Ok(msg),
            }
        }
    }
    use antelope_primitives::{BlockHeader, BlockSlot, Name, SignedBlockHeader};
    use std::str::FromStr;

    fn make_raw_signed_block(prev: Checksum256, slot: u32) -> (u32, Checksum256, Vec<u8>) {
        let sb = antelope_primitives::SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(slot),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: prev,
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1 << 31,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        let bn = sb.block_num();
        let bid = sb.block_id().unwrap();
        let raw = sb.to_fc_bytes().unwrap();
        (bn, bid, raw)
    }

    #[tokio::test]
    async fn p2p_server_handshake_sync_request_wrong_chain_and_sb06_oversized_frame() {
        let chain_id = Checksum256::from_bytes([0x42; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));

        let mut prev = [0u8; 32];
        prev[0..4].copy_from_slice(&99u32.to_be_bytes());
        let (bn100, id100, raw100) = make_raw_signed_block(Checksum256::from_bytes(prev), 1000);
        let (bn101, id101, raw101) = make_raw_signed_block(id100, 1001);
        provider.insert_block(bn100, id100, raw100);
        provider.insert_block(bn101, id101, raw101);
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: bn100,
            lib_block_id: id100,
            head_block_num: bn101,
            head_block_id: id101,
        });

        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_frame_bytes = 64 * 1024;
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        // 1. Valid client handshake + sync_request streams both blocks cleanly.
        let mut client = P2pClient::connect(
            &addr.to_string(),
            chain_id,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        let peer_hs = client
            .handshake(chain_id, bn100, id100, bn100, id100, Duration::from_secs(2))
            .await
            .expect("handshake");
        assert_eq!(peer_hs.fork_db_head_num, bn101);
        assert_eq!(peer_hs.fork_db_head_id, id101);

        client
            .request_sync_blocks(bn100, bn101, Duration::from_secs(2))
            .await
            .unwrap();
        let m1 = recv_past_sync_notices(&mut client, Duration::from_secs(2))
            .await
            .unwrap();
        let m2 = client.recv_message(Duration::from_secs(2)).await.unwrap();
        match (m1, m2) {
            (NetMessage::SignedBlock(b1), NetMessage::SignedBlock(b2)) => {
                assert_eq!(b1.block_num(), bn100);
                assert_eq!(b1.block_id().unwrap(), id100);
                assert_eq!(b2.block_num(), bn101);
                assert_eq!(b2.block_id().unwrap(), id101);
            }
            other => panic!("expected 2 SignedBlocks, got {other:?}"),
        }

        // 2. Wrong chain_id receives GoAway(WrongChain).
        let wrong_chain = Checksum256::from_bytes([0x99; 32]);
        let mut bad_client = P2pClient::connect(
            &addr.to_string(),
            wrong_chain,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let err = bad_client
            .handshake(
                wrong_chain,
                0,
                Checksum256::ZERO,
                0,
                Checksum256::ZERO,
                Duration::from_secs(2),
            )
            .await
            .expect_err("wrong chain must fail");
        assert!(matches!(
            err,
            P2pError::GoAway {
                reason: GoAwayReason::WrongChain,
                ..
            }
        ));

        // 3. SB-06 oversized frame (> max_frame_bytes) disconnects abuser without crashing server.
        let mut raw_sock = TcpStream::connect(addr).await.unwrap();
        let huge: u32 = 16 * 1024 * 1024;
        raw_sock.write_all(&huge.to_le_bytes()).await.unwrap();
        raw_sock.flush().await.unwrap();
        drop(raw_sock);

        // Server stays healthy after oversized-frame attack.
        let mut client2 = P2pClient::connect(
            &addr.to_string(),
            chain_id,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let hs2 = client2
            .handshake(
                chain_id,
                0,
                Checksum256::ZERO,
                0,
                Checksum256::ZERO,
                Duration::from_secs(2),
            )
            .await
            .expect("server must survive oversized frame");
        assert_eq!(hs2.chain_id, chain_id);

        handle.wait_stopped().await;
    }

    #[tokio::test]
    async fn p2p_server_enforces_max_peers_self_connect_pre_handshake_auth_and_broadcast_filters() {
        let chain_id = Checksum256::from_bytes([0x55; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut prev = [0u8; 32];
        prev[0..4].copy_from_slice(&199u32.to_be_bytes());
        let (bn200, id200, raw200) = make_raw_signed_block(Checksum256::from_bytes(prev), 2000);
        provider.insert_block(bn200, id200, raw200.clone());

        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_peers = 2;
        // This test asserts on exact frame sequences and on windows in which a peer must
        // receive nothing. The server's keepalive ping (10 s after a peer's handshake by
        // default) and its heartbeat timeout (20 s) are unrelated to what is tested here, and on
        // a slow machine they can fall inside those windows. Both are covered by their own
        // tests, so here they are moved out of reach.
        cfg.keepalive_interval = Duration::from_secs(3600);
        cfg.idle_timeout = Duration::from_secs(3600);
        let server_node_id = cfg.node_id;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        // 1. Pre-handshake SyncRequest must be rejected with GoAway(Authentication).
        {
            let mut raw = TcpStream::connect(addr).await.unwrap();
            let sr = NetMessage::SyncRequest(crate::p2p::SyncRequestMessage {
                start_block: bn200,
                end_block: bn200,
            });
            let frame = encode_net_message_frame(&sr, DEFAULT_MAX_FRAME_BYTES).unwrap();
            raw.write_all(&frame).await.unwrap();
            raw.flush().await.unwrap();
            let mut hdr = [0u8; 4];
            raw.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr) as usize;
            let mut body = vec![0u8; len];
            raw.read_exact(&mut body).await.unwrap();
            assert!(matches!(
                NetMessage::decode_payload(&body).unwrap(),
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::Authentication,
                    ..
                })
            ));
        }

        // 2. Self-connect (matching server node_id) receives GoAway(SelfConnect).
        {
            let mut raw = TcpStream::connect(addr).await.unwrap();
            let hs = NetMessage::Handshake(Box::new(HandshakeMessage {
                network_version: LIGHT_CLIENT_NETWORK_VERSION,
                chain_id,
                node_id: server_node_id,
                key: WirePublicKey::K1([0u8; 33]),
                time: now_ns(),
                token: Checksum256::ZERO,
                sig: WireSignature::K1([0u8; 65]),
                p2p_address: "127.0.0.1:1".into(),
                fork_db_root_num: 0,
                fork_db_root_id: Checksum256::ZERO,
                fork_db_head_num: 0,
                fork_db_head_id: Checksum256::ZERO,
                os: "test".into(),
                agent: "test".into(),
                generation: 1,
            }));
            let frame = encode_net_message_frame(&hs, DEFAULT_MAX_FRAME_BYTES).unwrap();
            raw.write_all(&frame).await.unwrap();
            raw.flush().await.unwrap();
            let mut hdr = [0u8; 4];
            raw.read_exact(&mut hdr).await.unwrap();
            let len = u32::from_le_bytes(hdr) as usize;
            let mut body = vec![0u8; len];
            raw.read_exact(&mut body).await.unwrap();
            assert!(matches!(
                NetMessage::decode_payload(&body).unwrap(),
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::SelfConnect,
                    ..
                })
            ));
        }

        // 3. Fill both peer slots (one `:blk` blocks-only P2pClient + one full peer without `:blk`),
        //    verify 3rd peer is dropped at max_peers without disturbing existing peers.
        let mut c1 = P2pClient::connect(
            &addr.to_string(),
            chain_id,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        c1.handshake(
            chain_id,
            0,
            Checksum256::ZERO,
            bn200 - 1,
            Checksum256::from_bytes(prev),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

        let mut c2_raw = TcpStream::connect(addr).await.unwrap();
        let full_hs = NetMessage::Handshake(Box::new(HandshakeMessage {
            network_version: LIGHT_CLIENT_NETWORK_VERSION,
            chain_id,
            node_id: Checksum256::from_bytes([0xBB; 32]),
            key: WirePublicKey::K1([0u8; 33]),
            time: now_ns(),
            token: Checksum256::ZERO,
            sig: WireSignature::K1([0u8; 65]),
            p2p_address: "127.0.0.1:2 - abcdef0".into(),
            fork_db_root_num: 0,
            fork_db_root_id: Checksum256::ZERO,
            fork_db_head_num: bn200 - 1,
            fork_db_head_id: Checksum256::from_bytes(prev),
            os: "test".into(),
            agent: "full-peer".into(),
            generation: 1,
        }));
        c2_raw
            .write_all(&encode_net_message_frame(&full_hs, DEFAULT_MAX_FRAME_BYTES).unwrap())
            .await
            .unwrap();
        // Read server handshake reply on c2_raw.
        let mut hdr = [0u8; 4];
        c2_raw.read_exact(&mut hdr).await.unwrap();
        let mut hs_body = vec![0u8; u32::from_le_bytes(hdr) as usize];
        c2_raw.read_exact(&mut hs_body).await.unwrap();
        assert!(matches!(
            NetMessage::decode_payload(&hs_body).unwrap(),
            NetMessage::Handshake(_)
        ));

        // 3rd peer exceeds max_peers=2 -> closed cleanly on connect/handshake.
        let mut c3 = P2pClient::connect(
            &addr.to_string(),
            chain_id,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        assert!(
            c3.handshake(
                chain_id,
                0,
                Checksum256::ZERO,
                0,
                Checksum256::ZERO,
                Duration::from_millis(500),
            )
            .await
            .is_err()
        );

        // Broadcast packed transaction: ONLY full peer (c2) receives it; `:blk` peer (c1) skips it!
        assert_eq!(handle.peer_count(), 2);
        assert_eq!(handle.broadcast_packed_transaction(vec![1, 2, 3, 4]), 1);
        assert_eq!(handle.broadcast_raw_signed_block(raw200.clone()), 2);

        // c1 (`:blk`) skips the tx and directly receives the signed block.
        let m1 = recv_past_sync_notices(&mut c1, Duration::from_secs(2))
            .await
            .unwrap();
        assert!(matches!(m1, NetMessage::SignedBlock(b) if b.block_num() == bn200));

        // c2 (full peer) receives BOTH the packed transaction and the signed block
        // (with priority queuing, the high-priority signed block may preempt the tx).
        let read_msg = async |s: &mut TcpStream| -> NetMessage {
            let mut h = [0u8; 4];
            s.read_exact(&mut h).await.unwrap();
            let mut b = vec![0u8; u32::from_le_bytes(h) as usize];
            s.read_exact(&mut b).await.unwrap();
            NetMessage::decode_payload(&b).unwrap()
        };
        let mut saw_tx = false;
        let mut saw_blk = false;
        // Past the sync notices sent after the handshake (Spring `recv_handshake`).
        while !(saw_tx && saw_blk) {
            match read_msg(&mut c2_raw).await {
                NetMessage::PackedTransaction { .. } => saw_tx = true,
                NetMessage::SignedBlock(b) if b.block_num() == bn200 => saw_blk = true,
                NetMessage::Notice(_) | NetMessage::Request(_) if !saw_tx && !saw_blk => {}
                other => panic!("unexpected frame on full peer c2: {other:?}"),
            }
        }
        assert!(
            saw_tx && saw_blk,
            "full peer c2 must receive both tx and block"
        );

        // c2 sends a signed block inbound -> emitted on `events` receiver AND NOT blindly
        // re-broadcast to c1 prior to runtime consensus/signature validation! (A block the
        // provider does not hold yet: one it already has is skipped from its header alone.)
        let (bn201, _, raw201) = make_raw_signed_block(id200, 2001);
        let inbound_frame = encode_raw_variant_frame(7, &raw201, DEFAULT_MAX_FRAME_BYTES).unwrap();
        c2_raw.write_all(&inbound_frame).await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("inbound event timeout")
            .expect("inbound event");
        assert!(matches!(
            ev,
            InboundP2pEvent::SignedBlock { block, .. } if block.block_num() == bn201
        ));
        // No frame of any kind may reach c1 here; what did arrive is printed, so a relayed
        // block or a notice about it is seen for what it is.
        let quiet = c1.recv_message(Duration::from_millis(120)).await;
        assert!(
            matches!(quiet, Err(P2pError::Timeout(_))),
            "unvalidated inbound block must NOT be blindly amplified to other peers; \
             c1 received {quiet:?}"
        );

        // Verify Spring-exact TimeMessage handling: org==0 ping gets 1 pong, org!=0 pong never bounces.
        let ping_frame = encode_net_message_frame(
            &NetMessage::Time(TimeMessage {
                org: 0,
                rec: 0,
                xmt: 42_000_000,
                dst: 0,
            }),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .unwrap();
        c2_raw.write_all(&ping_frame).await.unwrap();
        let pong = read_msg(&mut c2_raw).await;
        assert!(matches!(pong, NetMessage::Time(tm) if tm.org == 42_000_000 && tm.xmt > 0));

        let pong_frame = encode_net_message_frame(
            &NetMessage::Time(TimeMessage {
                org: 99_000_000,
                rec: 99_000_100,
                xmt: 99_000_200,
                dst: 0,
            }),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .unwrap();
        c2_raw.write_all(&pong_frame).await.unwrap();
        let mut probe_hdr = [0u8; 4];
        assert!(
            tokio::time::timeout(
                Duration::from_millis(120),
                c2_raw.read_exact(&mut probe_hdr)
            )
            .await
            .is_err(),
            "server must NOT bounce back TimeMessage pongs (org != 0)"
        );

        handle.wait_stopped().await;
    }

    #[tokio::test]
    async fn time_message_ping_replies_once_and_pong_does_not_bounce() {
        let chain_id = Checksum256::from_bytes([0xCC; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.io_timeout = Duration::from_secs(2);
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind server");
        let addr = handle.local_addr();

        let mut client = P2pClient::connect(
            &addr.to_string(),
            chain_id,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        let _hs = client
            .handshake(
                chain_id,
                0,
                Checksum256::ZERO,
                0,
                Checksum256::ZERO,
                Duration::from_secs(2),
            )
            .await
            .expect("handshake");

        let (mut rx, mut tx) = client.into_split();

        // 1. Client initiates ping (`org == 0, xmt == org_ns`) -> server replies with `org == org_ns`.
        let org_ns = tx
            .send_time_ping(Duration::from_secs(2))
            .await
            .expect("send ping");
        assert!(org_ns > 0);
        let (pong, _) = rx
            .recv_message_with_raw(Duration::from_secs(2))
            .await
            .expect("recv pong");
        match pong {
            NetMessage::Time(tm) => {
                assert_eq!(tm.org, org_ns);
                assert!(tm.xmt > 0);
            }
            other => panic!("expected NetMessage::Time pong, got {other:?}"),
        }

        // 2. Client sends a pong (`org != 0`) -> server MUST NOT reply (prevents ping-pong loop).
        tx.send_message(
            &NetMessage::Time(TimeMessage {
                org: org_ns,
                rec: org_ns,
                xmt: org_ns,
                dst: 0,
            }),
            Duration::from_secs(2),
        )
        .await
        .expect("send pong");
        assert!(
            matches!(
                rx.recv_message_with_raw(Duration::from_millis(150)).await,
                Err(P2pError::Timeout(_))
            ),
            "server must not bounce a non-zero org time_message pong"
        );

        handle.wait_stopped().await;
    }

    /// PRR-047: unusable blocks are counted per 2 ms window like Spring `block_status_monitor`:
    /// a burst inside one window counts once, the connection closes after 13 consecutive
    /// rejected windows, and an accepted block resets the count.
    #[test]
    fn prr047_inbound_rejections_are_counted_per_window_like_spring() {
        let (peer, close_rx) = InboundPeerControl::with_close_receiver();
        let t0 = Instant::now();
        // A burst of 1000 rejections within one window: no close, zero windows.
        for _ in 0..1000 {
            assert!(!peer.block_rejected_at(t0));
        }
        assert_eq!(peer.rejected_windows(), 0);
        assert_eq!(peer.consecutive_rejected(), 1000);
        assert!(!peer.is_closing());

        // An accepted block resets everything.
        peer.block_accepted();
        assert_eq!(peer.consecutive_rejected(), 0);

        // The first rejection opens a window; each later rejection at least one window after
        // the previous window start counts one more. The 13th counted window closes.
        let step = INBOUND_REJECTED_BLOCK_WINDOW;
        let at = |i: u32| t0 + step * i;
        assert!(!peer.block_rejected_at(at(10)));
        for i in 1..MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS {
            assert!(!peer.block_rejected_at(at(10 + i)));
            // More rejections inside the same window do not count.
            assert!(!peer.block_rejected_at(at(10 + i) + step / 2));
            assert_eq!(peer.rejected_windows(), i);
        }
        assert!(!peer.is_closing());
        assert!(peer.block_rejected_at(at(10 + MAX_INBOUND_CONSECUTIVE_REJECTED_WINDOWS)));
        assert!(peer.is_closing());
        assert_eq!(*close_rx.borrow(), Some(GoAwayReason::Unlinkable));
        // Only the first request reports a new close.
        assert!(!peer.block_rejected_at(at(30)));
        assert!(!peer.disconnect(GoAwayReason::Validation));
        assert_eq!(*close_rx.borrow(), Some(GoAwayReason::Unlinkable));
    }

    #[test]
    fn ip_cidr_parsing_and_matching_v4_v6_and_mapped() {
        let v4: IpCidr = "198.51.100.42/24".parse().expect("valid v4 cidr");
        assert_eq!(v4.network(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)));
        assert_eq!(v4.prefix_len(), 24);
        assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        assert!(v4.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 255))));
        assert!(!v4.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1))));
        // IPv4-mapped IPv6 matches IPv4 CIDR
        assert!(v4.contains(IpAddr::V6(Ipv4Addr::new(198, 51, 100, 7).to_ipv6_mapped())));

        let all_v4: IpCidr = "0.0.0.0/0".parse().expect("/0 valid");
        assert!(all_v4.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));

        let exact_v4: IpCidr = "203.0.113.5/32".parse().expect("/32 valid");
        assert!(exact_v4.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
        assert!(!exact_v4.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 6))));

        let v6: IpCidr = "2001:db8:abcd::1/48".parse().expect("valid v6 cidr");
        assert!(v6.contains("2001:db8:abcd:ffff::99".parse().unwrap()));
        assert!(!v6.contains("2001:db8:abce::1".parse().unwrap()));

        let exact_v6: IpCidr = "::1/128".parse().expect("/128 valid");
        assert!(exact_v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!exact_v6.contains(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));

        let all_v6: IpCidr = "::/0".parse().expect("::/0 valid");
        assert!(all_v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // Native IPv6 CIDRs outside `::ffff:0:0/96` MUST NOT falsely match native IPv4 addresses.
        let sample_v4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        assert!(!all_v6.contains(sample_v4));
        assert!(!all_v6.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let v6_zero_64: IpCidr = "::/64".parse().expect("::/64 valid");
        assert!(!v6_zero_64.contains(sample_v4));
        let v6_zero_80: IpCidr = "::/80".parse().expect("::/80 valid");
        assert!(!v6_zero_80.contains(sample_v4));
        let v6_zero_96: IpCidr = "::/96".parse().expect("::/96 valid");
        assert!(!v6_zero_96.contains(sample_v4));

        // Explicit IPv4-mapped IPv6 CIDRs (`::ffff:0:0/96` and sub-prefixes) DO match IPv4.
        let v4_mapped_cidr: IpCidr = "::ffff:198.51.100.0/120"
            .parse()
            .expect("valid v4-mapped v6 cidr");
        assert!(v4_mapped_cidr.contains(sample_v4));
        assert!(!v4_mapped_cidr.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 7))));
        let all_v4_mapped: IpCidr = "::ffff:0:0/96".parse().expect("valid ::ffff:0:0/96 cidr");
        assert!(all_v4_mapped.contains(sample_v4));

        assert!("198.51.100.1/33".parse::<IpCidr>().is_err());
        assert!("2001:db8::1/129".parse::<IpCidr>().is_err());
        assert!("not-a-cidr".parse::<IpCidr>().is_err());
    }

    /// PRR-046: we are "syncing from a peer" (Spring `lib_catchup`) while our head is below the
    /// highest LIB a current block connection advertised; transaction-only and closed
    /// connections do not count.
    #[test]
    fn peer_registry_tracks_lib_catchup_from_peer_handshakes() {
        let reg = Arc::new(PeerRegistry::new());
        assert!(!reg.syncing_from_peer(0));
        let a = reg
            .register_outbound_node_id(Checksum256::from_bytes([0x31; 32]))
            .expect("claim a");
        let b = reg
            .register_outbound_node_id(Checksum256::from_bytes([0x32; 32]))
            .expect("claim b");
        reg.note_peer_fork_db_root(a, Some(150));
        reg.note_peer_fork_db_root(b, Some(120));
        assert_eq!(reg.known_peer_fork_db_root(), 150);
        assert!(reg.syncing_from_peer(149));
        assert!(!reg.syncing_from_peer(150));
        // A re-handshake as a transaction-only connection forgets its LIB.
        reg.note_peer_fork_db_root(a, None);
        assert_eq!(reg.known_peer_fork_db_root(), 120);
        assert!(!reg.syncing_from_peer(130));
        // A closed connection forgets its LIB.
        reg.unregister_outbound_node_id(b);
        assert_eq!(reg.known_peer_fork_db_root(), 0);
        assert!(!reg.syncing_from_peer(0));
    }

    #[test]
    fn peer_registry_outbound_dedup_and_raii_cleanup() {
        let reg = Arc::new(PeerRegistry::new());
        let n1 = Checksum256::from_bytes([0x11; 32]);
        let n2 = Checksum256::from_bytes([0x22; 32]);

        let guard1 = reg.try_register_outbound(n1).expect("first claim succeeds");
        assert_eq!(guard1.node_id(), n1);
        assert!(reg.contains_node_id(&n1));
        assert_eq!(reg.active_node_count(), 1);
        assert_eq!(reg.peer_count(), 0); // outbound-only does not inflate inbound peer_count

        // Second registration of the same node_id must fail and increment rejection stats.
        assert!(reg.try_register_outbound(n1).is_none());
        assert_eq!(reg.stats().duplicate_rejections, 1);

        // Distinct node_id succeeds cleanly.
        let guard2 = reg
            .try_register_outbound(n2)
            .expect("distinct node succeeds");
        assert_eq!(reg.active_node_count(), 2);

        // Dropping guard1 releases n1 so it can be re-registered immediately.
        drop(guard1);
        assert!(!reg.contains_node_id(&n1));
        assert!(reg.contains_node_id(&n2));
        let _guard1_re = reg
            .try_register_outbound(n1)
            .expect("re-register after drop must succeed");
        drop(guard2);
        assert!(!reg.contains_node_id(&n2));
    }

    /// Builds a signed block numbered after `prev` whose single opaque block extension carries
    /// `ext_bytes` bytes, so its wire size is roughly `ext_bytes`.
    fn make_padded_raw_block(prev: Checksum256, slot: u32, ext_bytes: usize) -> (u32, Vec<u8>) {
        let sb = antelope_primitives::SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(slot),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: prev,
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1 << 31,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transactions: Vec::new(),
            block_extensions: vec![antelope_primitives::Extension {
                kind: 0x7FFF,
                data: vec![0xA5; ext_bytes],
            }],
        };
        (sb.block_num(), sb.to_fc_bytes().unwrap())
    }

    fn vote_frame(block_id: Checksum256) -> Vec<u8> {
        let sk = antelope_finality::BlsSecretKey::from_seed(&[0x33; 32]).expect("BLS seed");
        let sig = antelope_finality::bls_sign_vote(&sk, &block_id, true).expect("sign vote");
        let vote = VoteMessage {
            block_id,
            strong: true,
            finalizer_key: antelope_primitives::WireBlsPublicKey(*sk.public_key().as_bytes()),
            sig: antelope_primitives::WireBlsSignature(*sig.as_bytes()),
        };
        frame_payload(
            &encode_vote_payload(&vote).unwrap(),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .unwrap()
    }

    async fn handshaked_writer(
        addr: SocketAddr,
        chain_id: Checksum256,
    ) -> (crate::p2p::P2pReadHalf, crate::p2p::P2pWriteHalf) {
        let mut client = P2pClient::connect(
            &addr.to_string(),
            chain_id,
            Duration::from_secs(2),
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        client
            .handshake(
                chain_id,
                0,
                Checksum256::ZERO,
                0,
                Checksum256::ZERO,
                Duration::from_secs(2),
            )
            .await
            .expect("handshake");
        client.into_split()
    }

    async fn wait_for_stats(
        handle: &P2pServerHandle,
        what: &str,
        pred: impl Fn(&P2pServerStats) -> bool,
    ) -> P2pServerStats {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let stats = handle.stats();
            if pred(&stats) {
                return stats;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}: {stats:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// PRR-050: a peer streaming large blocks while the runtime is not consuming them is held to
    /// its byte share (the server stops reading its socket), and once the runtime drains the
    /// queue every block is delivered in order: bounded memory, no drops.
    #[tokio::test]
    async fn prr050_inbound_block_flood_is_byte_bounded_backpressured_and_lossless() {
        const BLOCKS: u32 = 40;
        const PEER_SHARE: usize = 512 * 1024;
        let chain_id = Checksum256::from_bytes([0x50; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_frame_bytes = 256 * 1024;
        cfg.max_messages_per_sec_per_peer = 100_000;
        cfg.inbound_peer_queue_bytes = PEER_SHARE;
        cfg.inbound_queue_bytes = 1024 * 1024;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let (_rx, mut tx) = handshaked_writer(handle.local_addr(), chain_id).await;

        let mut prev_bytes = [0u8; 32];
        prev_bytes[0..4].copy_from_slice(&999u32.to_be_bytes());
        let prev = Checksum256::from_bytes(prev_bytes);
        let frames: Vec<Vec<u8>> = (0..BLOCKS)
            .map(|i| {
                let (_, raw) = make_padded_raw_block(prev, 2_000 + i, 100 * 1024);
                encode_raw_variant_frame(7, &raw, 256 * 1024).expect("frame fits")
            })
            .collect();
        let sender = tokio::spawn(async move {
            for frame in frames {
                tx.send_raw_frame(&frame, Duration::from_secs(30))
                    .await
                    .expect("send block frame");
            }
            tx
        });

        // Nothing consumes the queue yet: the connection must stop at its share.
        let stats = wait_for_stats(&handle, "inbound backpressure", |s| {
            s.inbound_backpressure_waits >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let stats_after = handle.stats();
        assert!(
            stats_after.inbound_queued_bytes_peak <= PEER_SHARE as u64,
            "queued bytes must stay within the peer share: {stats_after:?}"
        );
        assert!(stats.inbound_queued_bytes > 0);

        // Drain: every block arrives, in order, nothing was dropped.
        for i in 0..BLOCKS {
            let ev = tokio::time::timeout(Duration::from_secs(10), events.recv())
                .await
                .unwrap_or_else(|_| panic!("timed out waiting for block {i}"))
                .expect("event channel open");
            match ev {
                InboundP2pEvent::SignedBlock { block, charge, .. } => {
                    assert_eq!(block.header.header.timestamp, BlockSlot::new(2_000 + i));
                    assert!(
                        charge.bytes() >= 200 * 1024,
                        "raw + decoded bytes are charged"
                    );
                }
                other => panic!("expected SignedBlock, got {other:?}"),
            }
        }
        let _tx = sender.await.expect("sender task");
        let drained =
            wait_for_stats(&handle, "queue drained", |s| s.inbound_queued_bytes == 0).await;
        assert!(drained.inbound_queued_bytes_peak <= PEER_SHARE as u64);
        assert_eq!(drained.consensus_frames_dropped, 0);
        handle.wait_stopped().await;
    }

    /// PRR-050: a peer flooding more votes than the old 1024-entry queue held cannot make the
    /// server drop an honest peer's block and vote; the flooder is backpressured instead.
    #[tokio::test]
    async fn prr050_vote_flood_backpressures_flooder_without_dropping_honest_consensus_frames() {
        const FLOOD_VOTES: usize = 3_000;
        let chain_id = Checksum256::from_bytes([0x51; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 1_000_000;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        let flood_id = Checksum256::from_bytes([0xAA; 32]);
        let honest_id = Checksum256::from_bytes([0xBB; 32]);
        let (_flood_rx, mut flood_tx) = handshaked_writer(addr, chain_id).await;
        let flooder = tokio::spawn(async move {
            let frame = vote_frame(flood_id);
            for _ in 0..FLOOD_VOTES {
                if flood_tx
                    .send_raw_frame(&frame, Duration::from_secs(30))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            flood_tx
        });
        wait_for_stats(&handle, "flooder backpressure", |s| {
            s.inbound_backpressure_waits >= 1
        })
        .await;

        let (_honest_rx, mut honest_tx) = handshaked_writer(addr, chain_id).await;
        let mut prev_bytes = [0u8; 32];
        prev_bytes[0..4].copy_from_slice(&41u32.to_be_bytes());
        let (honest_bn, honest_raw) =
            make_padded_raw_block(Checksum256::from_bytes(prev_bytes), 7_000, 16);
        honest_tx
            .send_raw_frame(
                &encode_raw_variant_frame(7, &honest_raw, DEFAULT_MAX_FRAME_BYTES).unwrap(),
                Duration::from_secs(5),
            )
            .await
            .expect("honest block");
        honest_tx
            .send_raw_frame(&vote_frame(honest_id), Duration::from_secs(5))
            .await
            .expect("honest vote");
        // Give the honest frames time to be read (they are queued, not dropped).
        tokio::time::sleep(Duration::from_millis(300)).await;

        let (mut saw_block, mut saw_vote, mut flood_seen) = (false, false, 0usize);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !(saw_block && saw_vote && flood_seen == FLOOD_VOTES) {
            assert!(
                Instant::now() < deadline,
                "honest block={saw_block} vote={saw_vote}, flood votes delivered {flood_seen}/{FLOOD_VOTES}: {:?}",
                handle.stats()
            );
            let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(1), events.recv()).await
            else {
                continue;
            };
            match ev {
                InboundP2pEvent::SignedBlock { block, .. } => {
                    assert_eq!(block.block_num(), honest_bn);
                    saw_block = true;
                }
                InboundP2pEvent::Vote { vote, .. } if vote.block_id == honest_id => saw_vote = true,
                InboundP2pEvent::Vote { vote, .. } => {
                    assert_eq!(vote.block_id, flood_id);
                    flood_seen += 1;
                }
                other @ (InboundP2pEvent::PackedTransaction { .. }
                | InboundP2pEvent::PqVote { .. }) => {
                    panic!("unexpected {other:?}")
                }
            }
        }
        let _flood_tx = flooder.await.expect("flooder");
        handle.wait_stopped().await;
    }

    /// Sends `payload` as one length-prefixed frame on a connection that never handshakes and
    /// returns the server's reply, asserting the server closes the connection after it.
    async fn unauthenticated_frame_reply(addr: SocketAddr, payload: &[u8]) -> NetMessage {
        let mut raw = TcpStream::connect(addr).await.unwrap();
        let len = u32::try_from(payload.len()).unwrap();
        raw.write_all(&len.to_le_bytes()).await.unwrap();
        raw.write_all(payload).await.unwrap();
        raw.flush().await.unwrap();
        let mut hdr = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), raw.read_exact(&mut hdr))
            .await
            .expect("reply in time")
            .expect("reply header");
        let mut body = vec![0u8; u32::from_le_bytes(hdr) as usize];
        raw.read_exact(&mut body).await.unwrap();
        let mut rest = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(10), raw.read(&mut rest))
            .await
            .expect("server closes the connection")
            .unwrap_or(0);
        assert_eq!(n, 0, "nothing may follow the go_away");
        NetMessage::decode_payload(&body).unwrap()
    }

    /// The runtime reaches its verdict on a block or vote some time after the frame arrived,
    /// and the peer chooses when its socket closes. A verdict on a connection whose task has
    /// already ended must still start the host's cooldown; the causes that are not the
    /// peer's fault must not.
    #[test]
    fn a_verdict_after_the_connection_ended_still_cools_the_host() {
        use crate::p2p_admission::{InboundAdmission, InboundAdmissionConfig, Refusal};
        type Verdict = fn(&InboundPeerControl) -> bool;
        let strikes: [Verdict; 3] = [
            |c| c.disconnect(GoAwayReason::FatalOther),
            InboundPeerControl::close_invalid_request,
            InboundPeerControl::close_sync_timeout,
        ];
        let benign: [Verdict; 3] = [
            InboundPeerControl::evict_duplicate,
            InboundPeerControl::disconnect_lagging,
            InboundPeerControl::close_sync_unavailable,
        ];
        let admission = InboundAdmission::new(InboundAdmissionConfig::default());
        for (i, (verdict, expect_strike)) in strikes
            .iter()
            .map(|v| (v, true))
            .chain(benign.iter().map(|v| (v, false)))
            .enumerate()
        {
            let host = std::net::IpAddr::from([203, 0, 113, i as u8 + 1]);
            let slot = admission.admit(host).expect("fresh host");
            let (control, close_rx) = InboundPeerControl::with_close_receiver();
            control.set_host_penalty(slot.penalty());
            // The connection task is gone: its receiver and its slot are dropped.
            drop(close_rx);
            drop(slot);
            assert!(verdict(&control), "first close request");
            assert!(!verdict(&control), "second close request");
            assert_eq!(
                admission.admit(host).err(),
                expect_strike.then_some(Refusal::CoolingDown),
                "verdict {i}"
            );
        }
    }

    /// A connection can be closing for a reason that is not the peer's fault when the runtime
    /// reaches a verdict on something it sent earlier. The first close request decides how the
    /// connection is closed; it must not decide whether the host is penalized.
    #[test]
    fn a_misbehavior_verdict_after_a_benign_close_still_cools_the_host() {
        use crate::p2p_admission::{InboundAdmission, InboundAdmissionConfig, Refusal};
        type Close = fn(&InboundPeerControl) -> bool;
        let benign: [Close; 3] = [
            InboundPeerControl::evict_duplicate,
            InboundPeerControl::disconnect_lagging,
            InboundPeerControl::close_sync_unavailable,
        ];
        let admission = InboundAdmission::new(InboundAdmissionConfig::default());
        for (i, close) in benign.iter().enumerate() {
            let host = std::net::IpAddr::from([203, 0, 113, i as u8 + 101]);
            let slot = admission.admit(host).expect("fresh host");
            let (control, _close_rx) = InboundPeerControl::with_close_receiver();
            control.set_host_penalty(slot.penalty());
            assert!(close(&control), "benign close is the first request");
            drop(slot);
            assert_eq!(admission.admit(host).err(), None, "no strike yet ({i})");
            assert!(
                !control.disconnect(GoAwayReason::FatalOther),
                "the verdict is not the first close request"
            );
            assert_eq!(
                admission.admit(host).err(),
                Some(Refusal::CoolingDown),
                "the verdict still counts ({i})"
            );
        }
    }

    /// `true` when the listener closed a fresh connection without reading anything from it.
    async fn refused_at_accept(addr: SocketAddr) -> bool {
        let Ok(mut raw) = TcpStream::connect(addr).await else {
            return true;
        };
        let mut byte = [0u8; 1];
        // An admitted connection stays open waiting for the handshake.
        tokio::time::timeout(Duration::from_millis(300), raw.read(&mut byte))
            .await
            .is_ok()
    }

    /// A host cannot hold more than its share of connections, and a host closed for
    /// misbehavior cannot simply reconnect: it is refused at accept time until its cooldown
    /// ends. Without the cooldown every disconnect penalty costs one TCP connect.
    #[tokio::test]
    async fn inbound_hosts_are_capped_and_cool_down_after_misbehavior() {
        let chain_id = Checksum256::from_bytes([0x53; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.inbound_admission = crate::p2p_admission::InboundAdmissionConfig {
            max_peers_per_host: 2,
            cooldown: Duration::from_millis(1500),
            cooldown_max: Duration::from_millis(1500),
            // The test host is loopback, which is exempt by default.
            limit_loopback: true,
            ..Default::default()
        };
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        // Two connections are admitted; the third from the same host is not.
        let first = TcpStream::connect(addr).await.unwrap();
        let second = TcpStream::connect(addr).await.unwrap();
        assert!(refused_at_accept(addr).await, "third connection admitted");
        assert_eq!(handle.stats().inbound_refused_host_limit, 1);
        assert_eq!(handle.stats().inbound_refused_cooldown, 0);

        // Closing them frees the host's share.
        drop((first, second));
        let deadline = Instant::now() + Duration::from_secs(10);
        while refused_at_accept(addr).await {
            assert!(Instant::now() < deadline, "host slots were never released");
        }

        // A block frame before the handshake is misbehavior: refused, and the host cools down.
        let reply = unauthenticated_frame_reply(addr, &[7, 0, 0, 0]).await;
        assert!(matches!(
            reply,
            NetMessage::GoAway(go) if go.reason == GoAwayReason::Authentication
        ));
        assert!(
            refused_at_accept(addr).await,
            "reconnect admitted during cooldown"
        );
        assert!(
            refused_at_accept(addr).await,
            "reconnect admitted during cooldown"
        );
        let stats = handle.stats();
        assert_eq!(stats.inbound_refused_cooldown, 2, "{stats:?}");
        assert_eq!(handle.peer_count(), 0);

        // After the cooldown the host is admitted again.
        tokio::time::sleep(Duration::from_millis(1600)).await;
        assert!(
            !refused_at_accept(addr).await,
            "host still refused after its cooldown"
        );
        handle.shutdown();
    }

    /// Sends the header of a `len`-byte frame and the start of its body on a connection that
    /// never handshakes, and asserts the server closes the connection without a reply and
    /// without waiting for the rest of the body (the body timeout is 30 s).
    async fn unauthenticated_frame_is_closed_on_its_header(
        addr: SocketAddr,
        len: usize,
        body_start: &[u8],
    ) {
        let mut raw = TcpStream::connect(addr).await.unwrap();
        raw.write_all(&u32::try_from(len).unwrap().to_le_bytes())
            .await
            .unwrap();
        // The server may already have closed on the header.
        let _ = raw.write_all(body_start).await;
        let _ = raw.flush().await;
        let mut rest = [0u8; 16];
        let n = tokio::time::timeout(Duration::from_secs(5), raw.read(&mut rest))
            .await
            .expect("closed on the header, not after the body timeout")
            .unwrap_or(0);
        assert_eq!(n, 0, "no reply to an oversized pre-handshake frame");
    }

    /// PRR-050: before its handshake a connection may only send frames that fit a handshake
    /// or a BP peering prelude frame. A larger one is closed on its 4-byte header, whatever
    /// tag it carries, so nothing of its body is buffered; a handshaked connection keeps the
    /// full frame limit.
    #[tokio::test]
    async fn prr050_pre_handshake_frames_above_the_handshake_ceiling_close_on_the_header() {
        let chain_id = Checksum256::from_bytes([0x53; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        // A frame of exactly the ceiling is read whole and judged by what it is: a block
        // before the handshake gets `go_away(authentication)`, which only a frame that was
        // read can get.
        let mut at_ceiling = vec![0u8; PRE_HANDSHAKE_MAX_FRAME_BYTES];
        at_ceiling[0] = 7;
        let reply = unauthenticated_frame_reply(addr, &at_ceiling).await;
        assert!(matches!(
            reply,
            NetMessage::GoAway(go) if go.reason == GoAwayReason::Authentication
        ));
        let read_whole = wait_for_stats(&handle, "the frame at the ceiling", |s| {
            s.unauthenticated_frames_rejected == 1
        })
        .await;
        assert_eq!(read_whole.inbound_block_decodes, 0, "{read_whole:?}");

        // One byte over the ceiling, and the largest frame the wire allows; tag 0 is a
        // `handshake_message`, the one message a new connection is expected to send.
        for len in [PRE_HANDSHAKE_MAX_FRAME_BYTES + 1, DEFAULT_MAX_FRAME_BYTES] {
            unauthenticated_frame_is_closed_on_its_header(addr, len, &[0, 0, 0]).await;
        }
        let stats = wait_for_stats(&handle, "two frames closed on their header", |s| {
            s.unauthenticated_frames_rejected == 3
        })
        .await;
        assert_eq!(stats.inbound_block_decodes, 0, "{stats:?}");

        // After the handshake a block frame far above the pre-handshake ceiling is read.
        let mut prev = [0u8; 32];
        prev[0..4].copy_from_slice(&299u32.to_be_bytes());
        let block = block_with_receipts(Checksum256::from_bytes(prev), 3_000, 4_000);
        let raw = block.to_fc_bytes().unwrap();
        assert!(raw.len() > 4 * PRE_HANDSHAKE_MAX_FRAME_BYTES);
        let frame = encode_raw_variant_frame(7, &raw, DEFAULT_MAX_FRAME_BYTES).unwrap();
        let (_rx, mut tx) = handshaked_writer(addr, chain_id).await;
        tx.send_raw_frame(&frame, Duration::from_secs(5))
            .await
            .expect("send block");
        let ev = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("block event in time")
            .expect("event channel open");
        assert!(
            matches!(&ev, InboundP2pEvent::SignedBlock { block: b, .. } if b.block_num() == block.block_num()),
            "expected the block, got {ev:?}"
        );
        handle.wait_stopped().await;
    }

    /// PRR-050: a connection that has not handshaked cannot make the listener decode a block.
    /// A maximum-size dense `signed_block` frame is closed on its header, and a small one
    /// hiding its tag behind a non-canonical `varuint32` is rejected with
    /// `go_away(authentication)` before any decode, so neither
    /// bypasses the byte budget and the decode-slot limit. After the handshake the same
    /// non-canonical tag is still recognised as a block and decoded under the budget, and the
    /// raw block handed to the runtime (stored and relayed) is the canonical block body, sliced
    /// after the tag as it was encoded, never at a fixed one-byte offset.
    #[tokio::test]
    async fn prr050_unauthenticated_block_frames_are_rejected_without_decoding() {
        let chain_id = Checksum256::from_bytes([0x52; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        let mut prev = [0u8; 32];
        prev[0..4].copy_from_slice(&299u32.to_be_bytes());
        let (bn, _, raw) = make_raw_signed_block(Checksum256::from_bytes(prev), 3_000);
        // Replace the empty `transactions` / `block_extensions` with ~700k minimal packed
        // receipts (11 wire bytes each): an ~7.7 MiB frame that decodes into millions of
        // heap objects.
        const RECEIPTS: u32 = 700_000;
        let mut dense = vec![7u8];
        dense.extend_from_slice(&raw[..raw.len() - 2]);
        let mut count = FcWriter::new();
        count.write_varuint32(RECEIPTS);
        dense.extend_from_slice(&count.into_bytes());
        for _ in 0..RECEIPTS {
            // status, cpu_usage_us, net_usage_words, variant(packed), sigs, compression,
            // context-free data, packed trx
            dense.extend_from_slice(&[0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        }
        dense.push(0);
        assert!(dense.len() < DEFAULT_MAX_FRAME_BYTES);

        let expect_auth = |msg: NetMessage| {
            assert!(
                matches!(
                    msg,
                    NetMessage::GoAway(GoAwayMessage {
                        reason: GoAwayReason::Authentication,
                        ..
                    })
                ),
                "expected go_away(authentication), got {msg:?}"
            );
        };
        unauthenticated_frame_is_closed_on_its_header(addr, dense.len(), &dense[..1024]).await;

        // The same tag 7 written as a non-canonical `varuint32` (0x87 0x00).
        let mut padded_tag = vec![0x87, 0x00];
        padded_tag.extend_from_slice(&raw);
        expect_auth(unauthenticated_frame_reply(addr, &padded_tag).await);

        let stats = handle.stats();
        assert_eq!(stats.unauthenticated_frames_rejected, 2, "{stats:?}");
        assert_eq!(
            stats.inbound_block_decodes, 0,
            "no block decoded: {stats:?}"
        );
        assert_eq!(stats.inbound_queued_bytes, 0, "{stats:?}");

        // After a handshake the non-canonical tag is still treated as a block: decoded once,
        // under the budget, and delivered.
        let (_rx, mut tx) = handshaked_writer(addr, chain_id).await;
        let mut frame = u32::try_from(padded_tag.len())
            .unwrap()
            .to_le_bytes()
            .to_vec();
        frame.extend_from_slice(&padded_tag);
        tx.send_raw_frame(&frame, Duration::from_secs(5))
            .await
            .expect("send block");
        let ev = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("block event in time")
            .expect("event channel open");
        match ev {
            InboundP2pEvent::SignedBlock {
                block,
                charge,
                raw_signed_block,
                ..
            } => {
                assert_eq!(block.block_num(), bn);
                assert!(charge.bytes() >= padded_tag.len(), "block is charged");
                // Not `[0x00, raw..]` (the tag's second byte followed by the block).
                assert_eq!(raw_signed_block, raw, "raw block is the canonical body");
                let reparsed = <antelope_primitives::SignedBlock as antelope_primitives::FcDecode>::from_fc_bytes(&raw_signed_block)
                    .expect("raw block decodes");
                assert_eq!(reparsed.block_num(), bn);
                assert_eq!(
                    reparsed.to_fc_bytes().unwrap(),
                    raw_signed_block,
                    "round-trips"
                );
            }
            other => panic!("expected SignedBlock, got {other:?}"),
        }
        let stats = handle.stats();
        assert_eq!(stats.inbound_block_decodes, 1, "{stats:?}");
        assert_eq!(stats.unauthenticated_frames_rejected, 2, "{stats:?}");
        handle.wait_stopped().await;
    }

    /// Item 1 of the PRR-050/051 review: lengths inside a block are `varuint32`s too, and the
    /// decoder accepts non-canonical ones (as Spring's `fc::raw::unpack` does). Such a block
    /// decodes to the same value, but its wire bytes are not what any node would store or
    /// relay: the raw block handed to the runtime must be the canonical re-encoding (Spring
    /// re-packs the block it unpacked), which round-trips and matches the canonical form.
    /// A `packed_transaction` behind a non-canonical tag is likewise sliced after the tag.
    #[tokio::test]
    async fn prr050_noncanonical_inner_length_is_stored_and_relayed_canonically() {
        let chain_id = Checksum256::from_bytes([0x53; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        let mut prev = [0u8; 32];
        prev[0..4].copy_from_slice(&41u32.to_be_bytes());
        let (bn, bid, raw) = make_raw_signed_block(Checksum256::from_bytes(prev), 4_000);
        // `raw` ends with the empty `transactions` and `block_extensions` counts (0x00 0x00).
        assert_eq!(&raw[raw.len() - 2..], &[0, 0]);
        // Same block, `transactions` count 0 written as the non-canonical `varuint32` 0x80 0x00
        // and a non-canonical tag 7 (0x87 0x00).
        let mut body = raw[..raw.len() - 2].to_vec();
        body.extend_from_slice(&[0x80, 0x00, 0x00]);
        assert_ne!(body, raw);
        let decoded = NetMessage::decode_payload(&[&[7u8][..], &body].concat()).unwrap();
        assert!(
            matches!(&decoded, NetMessage::SignedBlock(b) if b.block_num() == bn),
            "the non-canonical body decodes as the same block"
        );
        let mut payload = vec![0x87, 0x00];
        payload.extend_from_slice(&body);

        let (_rx, mut tx) = handshaked_writer(addr, chain_id).await;
        let send = |payload: &[u8]| {
            let mut frame = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
            frame.extend_from_slice(payload);
            frame
        };
        tx.send_raw_frame(&send(&payload), Duration::from_secs(5))
            .await
            .expect("send block");

        // A packed transaction behind the same non-canonical tag (8 as 0x88 0x00).
        let packed = antelope_primitives::PackedTransaction {
            signatures: Vec::new(),
            compression: antelope_primitives::CompressionType::None,
            packed_context_free_data: Vec::new(),
            packed_trx: vec![0xA5; 40],
        };
        let trx_body = packed.to_fc_bytes().unwrap();
        let mut trx_payload = vec![0x88, 0x00];
        trx_payload.extend_from_slice(&trx_body);
        tx.send_raw_frame(&send(&trx_payload), Duration::from_secs(5))
            .await
            .expect("send transaction");

        async fn next(events: &mut mpsc::Receiver<InboundP2pEvent>) -> InboundP2pEvent {
            tokio::time::timeout(Duration::from_secs(10), events.recv())
                .await
                .expect("event in time")
                .expect("event channel open")
        }
        match next(&mut events).await {
            InboundP2pEvent::SignedBlock {
                block,
                raw_signed_block,
                ..
            } => {
                assert_eq!(block.block_num(), bn);
                assert_eq!(
                    raw_signed_block, raw,
                    "stored and relayed in canonical form"
                );
                let reparsed =
                    <antelope_primitives::SignedBlock as antelope_primitives::FcDecode>::from_fc_bytes(&raw_signed_block).unwrap();
                assert_eq!(reparsed.block_id().unwrap(), bid);
                assert_eq!(reparsed.to_fc_bytes().unwrap(), raw_signed_block);
            }
            other => panic!("expected SignedBlock, got {other:?}"),
        }
        match next(&mut events).await {
            InboundP2pEvent::PackedTransaction { raw_payload, .. } => {
                assert_eq!(raw_payload, trx_body, "sliced after the two-byte tag");
            }
            other => panic!("expected PackedTransaction, got {other:?}"),
        }
        let stats = handle.stats();
        assert_eq!(stats.noncanonical_block_frames, 1, "{stats:?}");
        handle.wait_stopped().await;
    }
    /// PRR-050 review item 3: the block budget is a FIFO semaphore, so a connection waiting to
    /// reserve a large block holds up every later reservation on it. Votes are charged against
    /// their own sub-budget: while one connection's block event holds half the budget and
    /// another connection waits to reserve a block bigger than what is left, a third
    /// connection's vote is still delivered at once (it used to wait behind the block).
    #[tokio::test]
    async fn prr050_votes_are_not_queued_behind_a_waiting_block_reservation() {
        const PEER_SHARE: usize = 4 * 1024 * 1024;
        let chain_id = Checksum256::from_bytes([0x54; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.inbound_peer_queue_bytes = PEER_SHARE;
        cfg.inbound_queue_bytes = 6 * 1024 * 1024;
        let max_frame = cfg.max_frame_bytes;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();
        let mut prev_bytes = [0u8; 32];
        prev_bytes[0..4].copy_from_slice(&77u32.to_be_bytes());
        let prev = Checksum256::from_bytes(prev_bytes);

        // A: a 1 MiB block; its queued event keeps about 3 MiB of the 6 MiB budget.
        let (_ra, mut a) = handshaked_writer(addr, chain_id).await;
        let (_, raw_a) = make_padded_raw_block(prev, 5_000, 1024 * 1024);
        a.send_raw_frame(
            &encode_raw_variant_frame(7, &raw_a, max_frame).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .expect("send block A");
        let held = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("block A in time")
            .expect("event channel open");
        assert!(matches!(held, InboundP2pEvent::SignedBlock { .. }));
        let queued = handle.stats().inbound_queued_bytes;
        assert!(
            queued > 2 * 1024 * 1024,
            "block A holds the budget: {queued}"
        );

        // B: another 1 MiB block reserves its worst case (its whole 4 MiB share) before
        // decoding; less than that is left, so it waits at the head of the budget's queue.
        let (_rb, mut b) = handshaked_writer(addr, chain_id).await;
        let (_, raw_b) = make_padded_raw_block(prev, 5_001, 1024 * 1024);
        b.send_raw_frame(
            &encode_raw_variant_frame(7, &raw_b, max_frame).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .expect("send block B");
        wait_for_stats(&handle, "block B waiting for the budget", |s| {
            s.inbound_backpressure_waits >= 1
        })
        .await;

        // C: an honest vote is not stuck behind B.
        let (_rc, mut c) = handshaked_writer(addr, chain_id).await;
        c.send_raw_frame(
            &vote_frame(Checksum256::from_bytes([0x5A; 32])),
            Duration::from_secs(5),
        )
        .await
        .expect("send vote");
        let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("the vote must not wait behind the block reservation")
            .expect("event channel open");
        match ev {
            InboundP2pEvent::Vote { charge, .. } => {
                assert_eq!(charge.bytes(), vote_event_weight(), "byte-bounded");
            }
            other => panic!("expected the vote, got {other:?}"),
        }

        // Once A's block is consumed, B's block goes through: nothing was dropped.
        drop(held);
        let ev = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("block B in time")
            .expect("event channel open");
        assert!(matches!(ev, InboundP2pEvent::SignedBlock { .. }), "{ev:?}");
        handle.wait_stopped().await;
    }

    /// PRR-046: a queued post-quantum vote is charged its wire size against the vote budget.
    /// It used to be charged a classical vote's fixed weight (about 600 bytes) while holding a
    /// signature of up to 32 KiB, so the vote budget bounded the number of queued votes but
    /// not their memory.
    #[tokio::test]
    async fn prr046_queued_pq_vote_is_charged_its_wire_size() {
        let chain_id = Checksum256::from_bytes([0x57; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let (_r, mut w) = handshaked_writer(handle.local_addr(), chain_id).await;

        let sig_len = antelope_primitives::MAX_WIRE_LMS_SIGNATURE_LEN;
        let payload = encode_pq_vote_payload(&WirePqVoteMessage {
            block_id: Checksum256::from_bytes([0x5B; 32]),
            strong: true,
            key_hint: [0x11; 32],
            signature: antelope_primitives::PqQcVoteSignature::LmsHss(vec![0xA5; sig_len]),
        })
        .expect("encode PQ vote");
        w.send_raw_frame(
            &frame_payload(&payload, DEFAULT_MAX_FRAME_BYTES).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .expect("send PQ vote");
        let ev = tokio::time::timeout(Duration::from_secs(10), events.recv())
            .await
            .expect("PQ vote in time")
            .expect("event channel open");
        match ev {
            InboundP2pEvent::PqVote { charge, vote, .. } => {
                assert_eq!(vote.key_hint, [0x11; 32]);
                assert_eq!(charge.bytes(), pq_vote_event_weight(payload.len()));
                assert!(charge.bytes() > sig_len, "charged its real size");
                assert!(charge.bytes() > 50 * vote_event_weight());
                assert_eq!(
                    handle.stats().inbound_queued_bytes,
                    charge.bytes() as u64,
                    "counted while queued"
                );
            }
            other => panic!("expected the PQ vote, got {other:?}"),
        }
        assert_eq!(handle.stats().inbound_queued_bytes, 0, "released");

        // A small PQ vote is never charged less than a classical one, and no single vote is
        // charged more than a connection's whole vote share (it would wait forever).
        assert_eq!(pq_vote_event_weight(1), vote_event_weight());
        let budget = InboundBudget::defaults();
        assert!(pq_vote_event_weight(DEFAULT_MAX_FRAME_BYTES) > budget.vote_peer_bytes);
        let share = budget.new_vote_share();
        let registry = Arc::new(PeerRegistry::new());
        let charge = reserve_vote_charge(
            &budget,
            &share,
            &registry,
            pq_vote_event_weight(DEFAULT_MAX_FRAME_BYTES),
        )
        .await
        .expect("reserved");
        assert_eq!(charge.bytes(), budget.vote_peer_bytes);
        handle.wait_stopped().await;
    }

    /// PRR-049 review item 4: per-peer queues are weighted by bytes, like Spring's write queue,
    /// not by a frame count. Many small votes fit (the old 256-frame queue disconnected the
    /// peer at the 257th), a transaction flood only ever drops transactions, and blocks that
    /// exceed the consensus byte budget disconnect the lagging peer (to resync) rather than
    /// being skipped. A frame larger than the whole budget still fits into an empty queue.
    #[test]
    fn prr049_peer_queues_are_byte_weighted() {
        const CONSENSUS_BYTES: usize = 1024 * 1024;
        const TX_BYTES: usize = 64 * 1024;
        let registry = Arc::new(PeerRegistry::new());
        let guard = registry
            .try_register_outbound(Checksum256::from_bytes([0x56; 32]))
            .expect("outbound");
        let (cons_tx, mut cons_rx) =
            PeerQueue::channel(DEFAULT_PEER_CONSENSUS_QUEUE, CONSENSUS_BYTES);
        let (tx_tx, _tx_rx) = PeerQueue::channel(DEFAULT_PEER_TX_QUEUE, TX_BYTES);
        let cons_view = cons_tx.clone();
        let tx_view = tx_tx.clone();
        let (control, _close_rx) = InboundPeerControl::with_close_receiver();
        guard.attach_queues(
            "192.0.2.7:9876".parse().unwrap(),
            cons_tx,
            tx_tx,
            PeerGossipPolicy::full(),
            control.clone(),
            true,
        );

        for _ in 0..1_000 {
            assert_eq!(
                registry.broadcast_consensus_frame_except(vec![0x09; 200], None, None),
                1
            );
        }
        assert!(!control.is_closing(), "1,000 small votes fit");
        assert_eq!(cons_view.queued_bytes(), 200_000);

        let mut sent = 0;
        for _ in 0..10 {
            sent += registry.broadcast_tx_frame_except(vec![0x08; 16 * 1024], None, None);
        }
        assert_eq!(
            sent, 4,
            "the transaction byte budget holds four 16 KiB frames"
        );
        assert_eq!(tx_view.queued_bytes(), TX_BYTES);
        assert_eq!(registry.stats().tx_frames_dropped, 6);
        assert!(
            !control.is_closing(),
            "transactions never cost consensus room"
        );

        let (_, block) = make_padded_raw_block(Checksum256::ZERO, 1, 512 * 1024);
        let frame = encode_raw_variant_frame(7, &block, DEFAULT_MAX_FRAME_BYTES).unwrap();
        assert_eq!(
            registry.broadcast_consensus_frame_except(frame.clone(), None, None),
            1
        );
        assert_eq!(
            registry.broadcast_consensus_frame_except(frame, None, None),
            0,
            "over the byte budget"
        );
        assert!(control.is_closing());
        assert_eq!(control.close_cause(), PeerCloseCause::ConsensusLag);
        let stats = registry.stats();
        assert_eq!(stats.consensus_frames_dropped, 1, "{stats:?}");
        assert_eq!(stats.consensus_lag_disconnects, 1, "{stats:?}");

        // Written frames give their bytes back.
        while cons_rx.try_recv().is_ok() {}
        assert_eq!(cons_view.queued_bytes(), 0);

        let (big, _big_rx) = PeerQueue::channel(4, TX_BYTES);
        let frame: Arc<[u8]> = vec![0u8; 100 * 1024].into();
        assert_eq!(big.try_enqueue(&frame), Ok(()));
        assert_eq!(big.try_enqueue(&frame), Err(EnqueueError::Full));
    }

    /// A `packed_transaction` frame of about `body` bytes (the listener forwards the payload
    /// without decoding it).
    fn tx_frame(body: usize, fill: u8) -> Vec<u8> {
        let mut payload = vec![8u8];
        payload.extend(vec![fill; body]);
        frame_payload(&payload, DEFAULT_MAX_FRAME_BYTES).unwrap()
    }

    /// Review (blocking): inbound transactions used to reserve from the same FIFO block budget
    /// as `signed_block` frames, so transactions the runtime had not drained yet, plus one more
    /// waiting for room, made every later block reservation wait, from listener connections and
    /// outbound sessions alike. Transactions now have their own sub-budget and are dropped
    /// (counted) instead of waiting when it is used up, so a held-up transaction backlog never
    /// delays a block and never stops a connection from reading.
    #[tokio::test]
    async fn prr050_blocks_are_not_queued_behind_inbound_transactions() {
        const TX_PEERS: usize = 6;
        const TXS_PER_PEER: usize = 4;
        let chain_id = Checksum256::from_bytes([0x5B; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 1_000_000;
        cfg.inbound_peer_queue_bytes = 1024 * 1024;
        cfg.inbound_queue_bytes = 4 * 1024 * 1024;
        let max_frame = cfg.max_frame_bytes;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let addr = handle.local_addr();

        // Peers each send transactions the runtime does not consume yet: with the old shared
        // budget, about 300 KiB charged each, they exhaust the 4 MiB block budget and the next
        // one waits at its head.
        let mut tx_peers = Vec::new();
        for p in 0..TX_PEERS {
            let (rx, mut tx) = handshaked_writer(addr, chain_id).await;
            for i in 0..TXS_PER_PEER {
                tx.send_raw_frame(
                    &tx_frame(100 * 1024, (p * 16 + i) as u8),
                    Duration::from_secs(5),
                )
                .await
                .expect("send transaction");
            }
            tx_peers.push((rx, tx));
        }
        // Held (never dropped) by the test, as a busy runtime would.
        let mut held = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            while let Ok(ev) = events.try_recv() {
                assert!(
                    matches!(ev, InboundP2pEvent::PackedTransaction { .. }),
                    "{ev:?}"
                );
                held.push(ev);
            }
            let stats = handle.stats();
            if held.len() as u64 + stats.inbound_tx_dropped >= (TX_PEERS * TXS_PER_PEER) as u64 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "transactions not handled: {stats:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let stats = handle.stats();
        assert!(
            stats.inbound_tx_dropped >= 1,
            "the transaction budget is used up: {stats:?}"
        );
        assert!(
            held.iter().all(|ev| matches!(
                ev,
                InboundP2pEvent::PackedTransaction { charge, .. } if charge.bytes() >= 300 * 1024
            )),
            "transactions stay byte-charged"
        );

        // Another peer's block is delivered at once.
        let mut prev_bytes = [0u8; 32];
        prev_bytes[0..4].copy_from_slice(&41u32.to_be_bytes());
        let (_, raw) = make_padded_raw_block(Checksum256::from_bytes(prev_bytes), 6_000, 64 * 1024);
        let (_rb, mut b) = handshaked_writer(addr, chain_id).await;
        b.send_raw_frame(
            &encode_raw_variant_frame(7, &raw, max_frame).unwrap(),
            Duration::from_secs(5),
        )
        .await
        .expect("send block");
        let ev = tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("the block must not wait behind queued transactions")
            .expect("event channel open");
        assert!(matches!(ev, InboundP2pEvent::SignedBlock { .. }), "{ev:?}");

        // An outbound session on the same node-wide budget admits a block decode at once too.
        let session = SessionInboundBudget::new(&handle.peer_registry());
        let admitted = tokio::time::timeout(
            Duration::from_secs(5),
            session.admit_block_decode(raw.len() + 1),
        )
        .await
        .expect("an outbound session's block must not wait behind queued transactions");
        assert!(admitted.is_some());
        // The session's transactions are dropped, never waited for, once the budget is full.
        assert!(session.try_reserve_tx(900 * 1024).is_none());
        assert!(handle.stats().inbound_tx_dropped >= 2);

        // The transaction peers were never blocked from reading: they still answer a ping.
        for (rx, tx) in &mut tx_peers {
            let org = tx
                .send_time_ping(Duration::from_secs(5))
                .await
                .expect("ping");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                match rx.recv_message_with_raw(left).await {
                    Ok((NetMessage::Time(tm), _)) if tm.org == org => break,
                    Ok(_) => {}
                    Err(e) => panic!("transaction peer stalled: {e:?}"),
                }
            }
        }
        drop((held, ev, admitted));
        let drained =
            wait_for_stats(&handle, "budget released", |s| s.inbound_queued_bytes == 0).await;
        assert_eq!(drained.consensus_frames_dropped, 0);
        handle.wait_stopped().await;
    }

    /// Review (blocking): the listener's read loop races the next frame against a request to
    /// resend our handshake (sent whenever the runtime rejects one of the peer's blocks without
    /// closing). The frame used to be read with `read_exact`, which is not cancel-safe: a frame
    /// read part-way when the request arrived lost its bytes, the stream lost its framing, and
    /// the honest peer got `go_away(fatal_other)` and never redialed. The read now keeps its
    /// progress across such events.
    #[tokio::test]
    async fn prr047_handshake_resend_does_not_break_a_frame_read_part_way() {
        let chain_id = Checksum256::from_bytes([0x5C; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 1_000_000;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let (mut rx, mut tx) = handshaked_writer(handle.local_addr(), chain_id).await;

        // A vote, to get the connection's control handle from its event.
        tx.send_raw_frame(
            &vote_frame(Checksum256::from_bytes([0x5D; 32])),
            Duration::from_secs(5),
        )
        .await
        .expect("send vote");
        let peer = match tokio::time::timeout(Duration::from_secs(5), events.recv())
            .await
            .expect("vote in time")
            .expect("event channel open")
        {
            InboundP2pEvent::Vote { peer, .. } => peer,
            other => panic!("expected the vote, got {other:?}"),
        };

        // A ping frame written in two parts, with handshake resend requests in between.
        let ping = NetMessage::Time(TimeMessage {
            org: 0,
            rec: 0,
            xmt: 0x5E5E_5E5E,
            dst: 0,
        });
        let frame = encode_net_message_frame(&ping, DEFAULT_MAX_FRAME_BYTES).unwrap();
        let (first, second) = frame.split_at(14);
        tx.send_raw_frame(first, Duration::from_secs(5))
            .await
            .expect("first part");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!peer.block_rejected(), "one rejection does not close");
        tokio::time::sleep(Duration::from_millis(50)).await;
        peer.request_handshake();
        tokio::time::sleep(Duration::from_millis(50)).await;
        tx.send_raw_frame(second, Duration::from_secs(5))
            .await
            .expect("second part");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut handshakes = 0;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org == 0x5E5E_5E5E => break,
                Ok((NetMessage::Handshake(_), _)) => handshakes += 1,
                Ok((NetMessage::GoAway(ga), _)) => panic!("go_away {:?}", ga.reason),
                Ok(_) => {}
                Err(e) => panic!("connection broken while reading a frame part-way: {e:?}"),
            }
        }
        assert!(handshakes >= 1, "the handshake resend was still sent");
        assert!(!peer.is_closing());
        // Still open and in sync: a second ping is answered.
        let org = tx
            .send_time_ping(Duration::from_secs(5))
            .await
            .expect("ping");
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org == org => break,
                Ok((NetMessage::GoAway(ga), _)) => panic!("go_away {:?}", ga.reason),
                Ok(_) => {}
                Err(e) => panic!("connection broken: {e:?}"),
            }
        }
        handle.wait_stopped().await;
    }

    /// Review (non-blocking): an oversized frame header or a payload that does not decode used
    /// to be answered with `go_away(fatal_other)`, which makes a Spring peer stop redialing us
    /// for good. Spring (`start_read_message` / `process_next_message`) just closes the
    /// connection; so do we now.
    #[tokio::test]
    async fn prr050_undecodable_or_oversized_frames_close_without_go_away() {
        let chain_id = Checksum256::from_bytes([0x5F; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 1_000_000;
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind");

        // The header of a frame one byte over the limit, then its first body byte.
        let mut oversized = ((DEFAULT_MAX_FRAME_BYTES as u32) + 1)
            .to_le_bytes()
            .to_vec();
        oversized.push(7);
        // Unknown variant tag.
        let undecodable = frame_payload(&[0x7F, 0xDE, 0xAD], DEFAULT_MAX_FRAME_BYTES).unwrap();
        // A `time_message` cut short.
        let truncated = frame_payload(&[3, 0x01, 0x02], DEFAULT_MAX_FRAME_BYTES).unwrap();
        for (what, frame) in [
            ("oversized", oversized),
            ("undecodable", undecodable),
            ("truncated", truncated),
        ] {
            let (mut rx, mut tx) = handshaked_writer(handle.local_addr(), chain_id).await;
            tx.send_raw_frame(&frame, Duration::from_secs(5))
                .await
                .expect("send frame");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                match rx.recv_message_with_raw(left).await {
                    Ok((NetMessage::GoAway(ga), _)) => {
                        panic!("{what}: go_away {:?} instead of a plain close", ga.reason)
                    }
                    Ok(_) => {}
                    Err(P2pError::Closed | P2pError::Io(_)) => break,
                    Err(e) => panic!("{what}: connection not closed: {e:?}"),
                }
            }
        }
        handle.wait_stopped().await;
    }

    /// A signed block after `prev` whose body is `receipts` minimal deferred-id receipts.
    fn block_with_receipts(
        prev: Checksum256,
        slot: u32,
        receipts: usize,
    ) -> antelope_primitives::SignedBlock {
        let receipt = antelope_primitives::TransactionReceipt {
            header: antelope_primitives::TransactionReceiptHeader {
                status: antelope_primitives::TransactionStatus::Executed,
                cpu_usage_us: 1,
                net_usage_words: antelope_primitives::VarUint32(0),
            },
            trx: antelope_primitives::TransactionReceiptTrx::Id(Checksum256::ZERO),
        };
        antelope_primitives::SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(slot),
                    producer: Name::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: prev,
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1 << 31,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transactions: vec![receipt; receipts],
            block_extensions: Vec::new(),
        }
    }

    /// Review (blocking): every handshaked `signed_block` frame was decoded in full, under a
    /// full byte reservation and a decode slot, before the runtime found it stale (at or below
    /// LIB) or already known, and neither verdict was penalized: a free way to keep the block
    /// budget and every decode slot busy with large junk bodies under a stale or copied header.
    /// Like Spring `process_next_block_message`, such frames are now dropped from their header
    /// alone: no decode, no reservation, no event, no penalty, and the connection stays open.
    #[tokio::test]
    async fn prr050_stale_and_known_blocks_are_skipped_from_their_header_without_decoding() {
        const RECEIPTS: usize = 5_000;
        let chain_id = Checksum256::from_bytes([0x5E; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let numbered = |n: u32| {
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&n.to_be_bytes());
            Checksum256::from_bytes(id)
        };
        // We hold block #51 (after LIB #50).
        let known = block_with_receipts(numbered(50), 3_000, 0);
        let known_id = known.signed_header.header.block_id().unwrap();
        assert_eq!(known.block_num(), 51);
        provider.insert_block(51, known_id, known.to_fc_bytes().unwrap());
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 50,
            lib_block_id: numbered(50),
            head_block_num: 51,
            head_block_id: known_id,
        });
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 1_000_000;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind");
        let (mut rx, mut tx) = handshaked_writer(handle.local_addr(), chain_id).await;

        // (1) Block #10, below LIB, with a large body; (2) the real header of #51 with a junk
        // body (the id does not cover the body).
        let stale = block_with_receipts(numbered(9), 4_000, RECEIPTS);
        assert_eq!(stale.block_num(), 10);
        let mut copied = block_with_receipts(numbered(50), 4_001, RECEIPTS);
        copied.signed_header = known.signed_header.clone();
        assert_eq!(copied.signed_header.header.block_id().unwrap(), known_id);
        for sb in [&stale, &copied] {
            let frame =
                encode_raw_variant_frame(7, &sb.to_fc_bytes().unwrap(), DEFAULT_MAX_FRAME_BYTES)
                    .expect("frame fits");
            tx.send_raw_frame(&frame, Duration::from_secs(5))
                .await
                .expect("send block frame");
        }

        // The connection is still open: a ping sent after both frames gets its reply.
        let org = tx
            .send_time_ping(Duration::from_secs(5))
            .await
            .expect("ping");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org == org => break,
                Ok((NetMessage::GoAway(ga), _)) => panic!("go_away {:?}", ga.reason),
                Ok(_) => {}
                Err(e) => panic!("connection lost: {e:?}"),
            }
        }
        let stats = handle.stats();
        assert_eq!(stats.inbound_block_decodes, 0, "{stats:?}");
        assert_eq!(stats.inbound_queued_bytes_peak, 0, "{stats:?}");
        assert_eq!(stats.peer_blocks_duplicate_skipped, 1, "{stats:?}");
        assert!(
            events.try_recv().is_err(),
            "no block event may reach the runtime"
        );
        handle.wait_stopped().await;
    }
}

#[cfg(test)]
mod prr048_prr049_tests {
    use super::*;
    use crate::p2p::{P2pClient, P2pReadHalf, P2pWriteHalf};

    const IO: Duration = Duration::from_secs(5);

    async fn bind(cfg: P2pServerConfig, provider: Arc<InMemoryBlockProvider>) -> P2pServerHandle {
        let (handle, events) = P2pServer::bind(cfg, provider).await.expect("bind server");
        // Nothing in these tests is applied; keep the event channel open for the server.
        std::mem::forget(events);
        handle
    }

    async fn handshake_as(
        addr: SocketAddr,
        chain_id: Checksum256,
        node_id: Checksum256,
        head: u32,
    ) -> Result<(P2pReadHalf, P2pWriteHalf), P2pError> {
        let mut client = P2pClient::connect_full_node_with_node_id(
            &addr.to_string(),
            node_id,
            IO,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await?;
        client
            .handshake(chain_id, 0, Checksum256::ZERO, head, Checksum256::ZERO, IO)
            .await?;
        Ok(client.into_split())
    }

    /// Reads until a `sync_request_message` arrives, or `None` when nothing but other frames
    /// arrived within `within`.
    async fn next_sync_request(
        rx: &mut P2pReadHalf,
        within: Duration,
    ) -> Option<SyncRequestMessage> {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::SyncRequest(sr), _)) => return Some(sr),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
    }

    /// PRR-048: Spring's deterministic duplicate tie-break. When our `node_id` is lower than the
    /// peer's, the peer's inbound connection is kept next to our outbound session to it, in
    /// whichever order they connect (Spring `is_duplicate`: only the connection from the lower
    /// to the higher `node_id` counts as the duplicate, so the two sides never both close). When
    /// ours is higher, a new inbound connection is the duplicate.
    #[tokio::test]
    async fn prr048_inbound_duplicate_of_outbound_session_follows_spring_tie_break() {
        let chain_id = Checksum256::from_bytes([0x48; 32]);
        let peer = Checksum256::from_bytes([0x80; 32]);

        // Our node_id is lower: both directions are kept.
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.node_id = Checksum256::from_bytes([0x01; 32]);
        let handle = bind(cfg, Arc::new(InMemoryBlockProvider::new(chain_id))).await;
        let registry = handle.peer_registry();
        let outbound = registry
            .try_register_outbound(peer)
            .expect("outbound session");
        let (_rx, _tx) = handshake_as(handle.local_addr(), chain_id, peer, 0)
            .await
            .expect("lower local node_id keeps the peer's inbound connection");
        assert_eq!(handle.stats().duplicate_rejections, 0);
        assert!(handle.is_node_connected(&peer));
        drop(outbound);
        assert!(
            handle.is_node_connected(&peer),
            "the inbound connection still holds the node_id"
        );

        // Same order reversed: the outbound session (re)connects while the peer's inbound
        // connection is up. It is registered next to it, and the inbound one is not evicted.
        let outbound = registry
            .try_register_outbound(peer)
            .expect("an inbound holder never blocks the outbound session");
        assert_eq!(handle.stats().duplicate_evictions, 0);
        assert_eq!(handle.peer_count(), 1, "the inbound connection is kept");
        assert!(
            registry.try_register_outbound(peer).is_none(),
            "a second outbound session is still a duplicate"
        );
        drop(outbound);
        assert!(handle.is_node_connected(&peer));
        handle.shutdown();

        // Our node_id is higher: the new inbound connection is the duplicate.
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.node_id = Checksum256::from_bytes([0xF0; 32]);
        let handle = bind(cfg, Arc::new(InMemoryBlockProvider::new(chain_id))).await;
        let _outbound = handle
            .peer_registry()
            .try_register_outbound(peer)
            .expect("outbound session");
        let Err(err) = handshake_as(handle.local_addr(), chain_id, peer, 0).await else {
            panic!("higher local node_id rejects the duplicate");
        };
        assert!(
            matches!(
                err,
                P2pError::GoAway {
                    reason: GoAwayReason::Duplicate,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(handle.stats().duplicate_rejections, 1);
        handle.shutdown();
    }

    /// PRR-048: a squatter holding a configured peer's `node_id` on an inbound connection is
    /// evicted (`go_away(duplicate)`) when the outbound session to that peer registers, and a
    /// second outbound claim on the same node is still a duplicate.
    #[tokio::test]
    async fn prr048_outbound_session_evicts_inbound_squatter() {
        let chain_id = Checksum256::from_bytes([0x49; 32]);
        let victim = Checksum256::from_bytes([0x10; 32]);
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.node_id = Checksum256::from_bytes([0xF0; 32]);
        let handle = bind(cfg, Arc::new(InMemoryBlockProvider::new(chain_id))).await;
        let (mut squat_rx, _squat_tx) = handshake_as(handle.local_addr(), chain_id, victim, 0)
            .await
            .expect("squatter handshakes first");
        assert_eq!(handle.peer_count(), 1);

        let registry = handle.peer_registry();
        let guard = registry
            .try_register_outbound(victim)
            .expect("the configured outbound session is never blocked by an inbound claim");
        let mut evicted = false;
        loop {
            match squat_rx.recv_message_with_raw(IO).await {
                Ok((
                    NetMessage::GoAway(GoAwayMessage {
                        reason: GoAwayReason::Duplicate,
                        ..
                    }),
                    _,
                )) => evicted = true,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(evicted, "the squatter is told go_away(duplicate)");
        assert_eq!(handle.stats().duplicate_evictions, 1);
        let deadline = Instant::now() + IO;
        while handle.peer_count() != 0 {
            assert!(Instant::now() < deadline, "squatter not closed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(registry.try_register_outbound(victim).is_none());
        assert!(handle.is_node_connected(&victim));
        drop(guard);
        assert!(!handle.is_node_connected(&victim));
        handle.shutdown();
    }

    /// PRR-048: a handshaked connection that sends nothing for the heartbeat timeout is closed,
    /// while one that keeps pinging stays up; the server pings every keepalive interval.
    #[tokio::test]
    async fn prr048_idle_handshaked_connection_times_out_and_keepalive_pings() {
        let chain_id = Checksum256::from_bytes([0x4A; 32]);
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.idle_timeout = Duration::from_millis(600);
        cfg.keepalive_interval = Duration::from_millis(100);
        let handle = bind(cfg, Arc::new(InMemoryBlockProvider::new(chain_id))).await;
        let addr = handle.local_addr();

        let (mut idle_rx, _idle_tx) =
            handshake_as(addr, chain_id, Checksum256::from_bytes([0x21; 32]), 0)
                .await
                .expect("idle peer");
        let (mut live_rx, mut live_tx) =
            handshake_as(addr, chain_id, Checksum256::from_bytes([0x22; 32]), 0)
                .await
                .expect("live peer");

        // The live peer pings well within the idle timeout for longer than the timeout.
        let pinger = tokio::spawn(async move {
            for _ in 0..12 {
                if live_tx.send_time_ping(IO).await.is_err() {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            true
        });

        let started = Instant::now();
        let mut server_pings = 0u32;
        loop {
            match idle_rx.recv_message_with_raw(IO).await {
                Ok((NetMessage::Time(tm), _)) if tm.org == 0 && tm.xmt != 0 => server_pings += 1,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "idle connection must close after the heartbeat timeout"
        );
        assert!(server_pings >= 1, "the server sends keepalive pings");
        assert_eq!(handle.stats().idle_timeouts, 1);

        assert!(pinger.await.expect("pinger"), "live peer stays connected");
        // Still open: its ping is answered.
        let mut ponged = false;
        while let Ok((msg, _)) = live_rx
            .recv_message_with_raw(Duration::from_millis(300))
            .await
        {
            if matches!(msg, NetMessage::Time(tm) if tm.org != 0) {
                ponged = true;
            }
        }
        assert!(ponged);
        assert_eq!(handle.stats().idle_timeouts, 1);
        handle.shutdown();
    }

    /// PRR-048: an inbound peer that is ahead of us is used as a sync source. One inbound
    /// connection at a time is asked for blocks; when it delivers nothing for the sync response
    /// timeout its range is cancelled, the connection is closed without a go_away (Spring
    /// `sync_timeout` -> `close(true)`) and another inbound peer takes over.
    #[tokio::test]
    async fn prr048_inbound_peer_ahead_is_asked_for_blocks_and_stalled_source_is_replaced() {
        let chain_id = Checksum256::from_bytes([0x4B; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 10,
            lib_block_id: Checksum256::ZERO,
            head_block_num: 10,
            head_block_id: Checksum256::ZERO,
        });
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.sync_from_inbound_peers = true;
        cfg.max_sync_batch_blocks = 8;
        let handle = bind(cfg, provider).await;
        let addr = handle.local_addr();

        let (mut first_rx, _first_tx) =
            handshake_as(addr, chain_id, Checksum256::from_bytes([0x31; 32]), 40)
                .await
                .expect("first peer");
        let sr = next_sync_request(&mut first_rx, Duration::from_secs(3))
            .await
            .expect("the inbound peer that is ahead is asked for blocks");
        assert_eq!((sr.start_block, sr.end_block), (11, 18));

        let (mut second_rx, _second_tx) =
            handshake_as(addr, chain_id, Checksum256::from_bytes([0x32; 32]), 40)
                .await
                .expect("second peer");
        assert!(
            next_sync_request(&mut second_rx, Duration::from_secs(2))
                .await
                .is_none(),
            "only one inbound sync source at a time"
        );

        // The first source never delivers: its range is cancelled, the second one takes over.
        let cancel = next_sync_request(&mut first_rx, SYNC_RESPONSE_TIMEOUT)
            .await
            .expect("stalled range is cancelled");
        assert_eq!(cancel.end_block, 0);
        let sr = next_sync_request(&mut second_rx, Duration::from_secs(3))
            .await
            .expect("another inbound peer takes over");
        assert_eq!((sr.start_block, sr.end_block), (11, 18));
        let stats = handle.stats();
        assert_eq!(stats.inbound_sync_stalls, 1, "{stats:?}");
        assert_eq!(stats.inbound_sync_requests, 2, "{stats:?}");
        loop {
            match first_rx.recv_message_with_raw(IO).await {
                Ok((NetMessage::GoAway(ga), _)) => {
                    panic!("a timed-out sync source is closed silently, got {ga:?}")
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
        assert_eq!(handle.peer_count(), 1, "only the stalled source was closed");
        handle.shutdown();
    }

    /// PRR-048: sync progress is a block delivered by the source itself, as in Spring's
    /// per-connection `sync_wait`. A source that claims a high head and never serves loses the
    /// role after the sync response timeout even while our head keeps advancing through other
    /// peers. Before, any head movement counted as its progress and it kept the role.
    #[tokio::test]
    async fn prr048_inbound_sync_source_stalls_on_own_deliveries_not_head_movement() {
        let chain_id = Checksum256::from_bytes([0x4D; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let set_head = |num: u32| {
            provider.set_head_info(ChainHeadInfo {
                lib_block_num: 10,
                lib_block_id: Checksum256::ZERO,
                head_block_num: num,
                head_block_id: Checksum256::ZERO,
            });
        };
        set_head(10);
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.sync_from_inbound_peers = true;
        cfg.max_sync_batch_blocks = 64;
        let handle = bind(cfg, Arc::clone(&provider)).await;
        let (mut rx, _tx) = handshake_as(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x33; 32]),
            200,
        )
        .await
        .expect("peer");
        let sr = next_sync_request(&mut rx, Duration::from_secs(3))
            .await
            .expect("asked for blocks");
        assert_eq!((sr.start_block, sr.end_block), (11, 74));

        // Our head advances (through other peers) the whole time, staying inside the range.
        let started = Instant::now();
        let mut head = 10;
        let cancel = loop {
            assert!(
                started.elapsed() < SYNC_RESPONSE_TIMEOUT + Duration::from_secs(3),
                "a source that delivers nothing must lose the sync role"
            );
            head += 1;
            set_head(head);
            if let Some(sr) = next_sync_request(&mut rx, Duration::from_millis(300)).await {
                break sr;
            }
        };
        assert_eq!(cancel.end_block, 0, "{cancel:?}");
        assert!(head < 74);
        assert_eq!(handle.stats().inbound_sync_stalls, 1);
        handle.shutdown();
    }

    /// PRR-048: a peer whose handshake marks it transaction-only (`:trx`) is never asked for
    /// blocks; Spring ignores `sync_request_message` on such connections.
    #[tokio::test]
    async fn prr048_transaction_only_inbound_peer_is_not_a_sync_source() {
        let chain_id = Checksum256::from_bytes([0x4E; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 10,
            lib_block_id: Checksum256::ZERO,
            head_block_num: 10,
            head_block_id: Checksum256::ZERO,
        });
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.sync_from_inbound_peers = true;
        cfg.max_sync_batch_blocks = 8;
        let handle = bind(cfg, provider).await;
        let addr = handle.local_addr();

        let mut client = P2pClient::connect_full_node_with_node_id(
            &addr.to_string(),
            Checksum256::from_bytes([0x34; 32]),
            IO,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        let mut hs = HandshakeMessage::new_full_node(
            chain_id,
            Checksum256::from_bytes([0x34; 32]),
            0,
            Checksum256::ZERO,
            40,
            Checksum256::ZERO,
            1,
        );
        hs.p2p_address = "192.0.2.1:9876:trx - 3434343".to_string();
        client
            .send_message(&NetMessage::Handshake(Box::new(hs)), IO)
            .await
            .expect("handshake");
        let (mut trx_rx, _trx_tx) = client.into_split();
        assert!(
            next_sync_request(&mut trx_rx, Duration::from_secs(2))
                .await
                .is_none(),
            "a transaction-only peer is not asked for blocks"
        );

        // A regular peer with the same lead is.
        let (mut rx, _tx) = handshake_as(addr, chain_id, Checksum256::from_bytes([0x35; 32]), 40)
            .await
            .expect("peer");
        let sr = next_sync_request(&mut rx, Duration::from_secs(3))
            .await
            .expect("regular peer is asked for blocks");
        assert_eq!((sr.start_block, sr.end_block), (11, 18));
        handle.shutdown();
    }

    fn numbered_id(n: u32) -> Checksum256 {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        Checksum256::from_bytes(id)
    }

    /// Provider holding blocks `1..=20` whose body is `[n; 8]`.
    fn numbered_provider(chain_id: Checksum256) -> Arc<InMemoryBlockProvider> {
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        for n in 1..=20u32 {
            provider.insert_block(n, numbered_id(n), vec![n as u8; 8]);
        }
        provider
    }

    async fn next_served(rx: &mut mpsc::Receiver<OutFrame>) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("frame served in time")
            .expect("serving task alive")
            .as_bytes()[4..]
            .to_vec()
    }

    fn served_block(n: u32) -> Vec<u8> {
        let mut v = vec![7u8];
        v.extend(vec![n as u8; 8]);
        v
    }

    #[tokio::test]
    async fn live_block_waits_for_range_to_drain_despite_rehandshake() {
        let (server, mut rx, control, _close) = request_server(Checksum256::ZERO);
        let frame =
            encode_raw_variant_frame(7, &raw_block_numbered(11), DEFAULT_MAX_FRAME_BYTES).unwrap();
        control.set_peer_head(10);
        assert!(control.allows_consensus_frame(&frame));
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 10,
        });
        // A tip queued before the request must also be suppressed at write time.
        assert!(!control.allows_consensus_frame(&frame));
        let vote = encode_raw_variant_frame(9, &[0; 128], DEFAULT_MAX_FRAME_BYTES).unwrap();
        assert!(control.allows_consensus_frame(&vote));
        server.sync_request(SyncRequestMessage {
            start_block: 0,
            end_block: 0,
        });
        assert!(control.allows_consensus_frame(&frame));

        control.set_peer_head(0);
        assert!(!control.allows_consensus_frame(&frame));
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 10,
        });
        for n in 1..10 {
            assert_eq!(next_served(&mut rx).await, served_block(n));
        }
        let last = rx.recv().await.unwrap();
        assert_eq!(&last.as_bytes()[4..], served_block(10));
        // A re-handshake can still report the old head while the final write drains.
        control.set_peer_head(0);
        assert_eq!(server.shared.state().sent_through, 10);
        // Even with a near-tip head, consensus cannot overtake the last write.
        let next =
            encode_raw_variant_frame(7, &raw_block_numbered(10), DEFAULT_MAX_FRAME_BYTES).unwrap();
        assert!(!control.allows_consensus_frame(&next));
        assert!(!control.allows_consensus_frame(&frame));
        drop(last);
        tokio::time::timeout(IO, async {
            while !control.allows_consensus_frame(&frame) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("live after the last sync write");
        assert_eq!(control.inner.peer_head.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn idle_peer_gets_latest_head_when_refresh_cooldown_expires() {
        let provider = numbered_provider(Checksum256::ZERO);
        let (out, _rx) = PeerQueue::channel(1, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, _close) = InboundPeerControl::with_close_receiver();
        control.note_advertised_head(10);
        let server = PeerSyncServer::spawn(
            provider.clone(),
            out,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            Checksum256::ZERO,
        );
        tokio::time::timeout(IO, control.handshake_requested())
            .await
            .expect("initial refresh to head 20");
        let first = server.shared.state().last_refresh.unwrap();

        // Advance during cooldown, then leave the serving task idle.
        for n in 21..=35 {
            provider.insert_block(n, numbered_id(n), raw_block_numbered(n));
            assert!(!server.shared.state().allows_live_block(&control, n));
        }
        tokio::time::timeout(IO, control.handshake_requested())
            .await
            .expect("refresh without another broadcast");
        let state = server.shared.state();
        assert!(state.last_refresh.unwrap() >= first + Duration::from_secs(2));
        assert_eq!(state.advertised_head, Some(35));
    }

    /// PRR-049: the shared serving routine follows Spring `peer_requested`: a range is served in
    /// full regardless of the batch size, a request while one is in progress raises its end, and
    /// `end_block == 0` cancels.
    #[tokio::test]
    async fn prr049_shared_sync_server_serves_merges_and_cancels() {
        let chain_id = Checksum256::from_bytes([0x4C; 32]);
        let provider = numbered_provider(chain_id);
        let (out_tx, mut out_rx) = PeerQueue::channel(1, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, _close_rx) = InboundPeerControl::with_close_receiver();
        let server = PeerSyncServer::spawn(
            Arc::clone(&provider) as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            Checksum256::from_bytes([0x01; 32]),
        );

        // Not capped at `max_batch` (4): the whole range is served, as Spring does, and while
        // it is in progress the next chunk's request raises the end.
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 10,
        });
        assert_eq!(next_served(&mut out_rx).await, served_block(1));
        server.sync_request(SyncRequestMessage {
            start_block: 5,
            end_block: 12,
        });
        for n in 2..=12 {
            assert_eq!(next_served(&mut out_rx).await, served_block(n));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
                .await
                .is_err()
        );

        // Once a range is complete, a later request starts a fresh one.
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 2,
        });
        for n in 1..=2 {
            assert_eq!(next_served(&mut out_rx).await, served_block(n));
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(200), out_rx.recv())
                .await
                .is_err()
        );

        // A cancel stops the range in progress.
        server.sync_request(SyncRequestMessage {
            start_block: 11,
            end_block: 14,
        });
        assert_eq!(next_served(&mut out_rx).await, served_block(11));
        server.sync_request(SyncRequestMessage {
            start_block: 0,
            end_block: 0,
        });
        // At most the frames already queued or being handed over follow, never block #14.
        let mut tail = Vec::new();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await
        {
            tail.push(frame.as_bytes()[4..].to_vec());
        }
        assert!(tail.len() <= 2, "{tail:?}");
        assert!(!tail.contains(&served_block(14)), "{tail:?}");
        assert!(!control.is_closing());
    }

    /// PRR-049: like Spring `enqueue_sync_block`, a requested range that reaches a block we do
    /// not have ends with `go_away(benign_other)` after the blocks we could serve, and the
    /// connection is closed. Before, the range was dropped silently and the peer waited for
    /// blocks that never came.
    #[tokio::test]
    async fn prr049_unservable_sync_range_sends_benign_go_away_and_closes() {
        let chain_id = Checksum256::from_bytes([0x4F; 32]);
        let provider = numbered_provider(chain_id);
        let (out_tx, mut out_rx) = PeerQueue::channel(1, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, close_rx) = InboundPeerControl::with_close_receiver();
        let local = Checksum256::from_bytes([0x02; 32]);
        let server = PeerSyncServer::spawn(
            Arc::clone(&provider) as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            local,
        );
        server.sync_request(SyncRequestMessage {
            start_block: 15,
            end_block: 30,
        });
        for n in 15..=20 {
            assert_eq!(next_served(&mut out_rx).await, served_block(n));
        }
        let go_away = NetMessage::decode_payload(&next_served(&mut out_rx).await).unwrap();
        assert!(
            matches!(
                go_away,
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::BenignOther,
                    node_id
                }) if node_id == local
            ),
            "{go_away:?}"
        );
        // The connection is closed once the go_away was written, with no further go_away.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !control.is_closing() {
            assert!(Instant::now() < deadline, "connection not closed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(control.close_cause(), PeerCloseCause::SyncUnavailable);
        assert_eq!(*close_rx.borrow(), Some(GoAwayReason::BenignOther));
        // Nothing is served any more.
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 2,
        });
        assert!(!matches!(
            tokio::time::timeout(Duration::from_millis(200), out_rx.recv()).await,
            Ok(Some(_))
        ));
    }

    /// Provider whose next miss on a block number runs a hook first, to interleave a peer
    /// request with the serving task deterministically.
    struct HookedProvider {
        inner: InMemoryBlockProvider,
        on_miss: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl BlockProvider for HookedProvider {
        fn chain_id(&self) -> Checksum256 {
            self.inner.chain_id()
        }
        fn head_info(&self) -> ChainHeadInfo {
            self.inner.head_info()
        }
        fn get_raw_block_by_num(&self, block_num: u32) -> Option<Vec<u8>> {
            let raw = self.inner.get_raw_block_by_num(block_num);
            if raw.is_none()
                && let Some(hook) = self.on_miss.lock().unwrap().take()
            {
                hook();
            }
            raw
        }
        fn get_raw_block_by_id(&self, block_id: &Checksum256) -> Option<Vec<u8>> {
            self.inner.get_raw_block_by_id(block_id)
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn range_and_fork_lookups_run_off_the_peer_event_loop() {
        let event_loop = std::thread::current().id();
        for fork in [false, true] {
            let (send, called) = tokio::sync::oneshot::channel();
            let provider = Arc::new(HookedProvider {
                inner: InMemoryBlockProvider::new(Checksum256::ZERO),
                on_miss: std::sync::Mutex::new(Some(Box::new(move || {
                    send.send(std::thread::current().id()).unwrap();
                }))),
            });
            let (out_tx, _out_rx) = PeerQueue::channel(1, DEFAULT_PEER_SYNC_QUEUE_BYTES);
            let (control, _close_rx) = InboundPeerControl::with_close_receiver();
            let server = PeerSyncServer::spawn(
                provider,
                out_tx,
                DEFAULT_MAX_FRAME_BYTES,
                control,
                Checksum256::ZERO,
            );
            if fork {
                assert_eq!(server.block_on_fork(&numbered_id(1)).await, (true, true));
            } else {
                server.sync_request(SyncRequestMessage {
                    start_block: 1,
                    end_block: 1,
                });
            }
            let worker = tokio::time::timeout(std::time::Duration::from_secs(5), called)
                .await
                .expect("lookup never started")
                .unwrap();
            assert_ne!(worker, event_loop);
        }
    }

    /// PRR-049: the serving task fetches a block without holding the range lock. A peer that
    /// raises the end of the range while the fetch of a missing block is in flight does not
    /// revive the range past that block (Spring serves strictly in order and stops there); a
    /// peer that cancelled and replaced the range meanwhile gets its new range served and is
    /// not sent away for the old one. Before, a raised end made the task skip the missing block
    /// and keep serving past the gap.
    #[tokio::test]
    async fn prr049_sync_range_update_racing_a_missing_block_is_resolved_in_order() {
        let chain_id = Checksum256::from_bytes([0x50; 32]);
        let inner = InMemoryBlockProvider::new(chain_id);
        for n in (1..=5u32).chain(7..=10) {
            inner.insert_block(n, numbered_id(n), vec![n as u8; 8]);
        }

        // 1. The end is raised (6 -> 10) while block #6, which we lack, is being fetched.
        let provider = Arc::new(HookedProvider {
            inner: inner.clone(),
            on_miss: std::sync::Mutex::new(None),
        });
        let (out_tx, mut out_rx) = PeerQueue::channel(1, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, _close_rx) = InboundPeerControl::with_close_receiver();
        let server = PeerSyncServer::spawn(
            Arc::clone(&provider) as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            Checksum256::ZERO,
        );
        let shared = Arc::clone(&server.shared);
        *provider.on_miss.lock().unwrap() = Some(Box::new(move || {
            shared.sync_request(SyncRequestMessage {
                start_block: 1,
                end_block: 10,
            });
        }));
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 6,
        });
        for n in 1..=5 {
            assert_eq!(next_served(&mut out_rx).await, served_block(n));
        }
        let msg = NetMessage::decode_payload(&next_served(&mut out_rx).await).unwrap();
        assert!(
            matches!(
                msg,
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::BenignOther,
                    ..
                })
            ),
            "the range ends at the missing block #6, never skips to #7: {msg:?}"
        );

        // 2. The range is cancelled and replaced (7..=10) while block #6 is being fetched.
        let provider = Arc::new(HookedProvider {
            inner,
            on_miss: std::sync::Mutex::new(None),
        });
        let (out_tx, mut out_rx) = PeerQueue::channel(1, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, _close_rx) = InboundPeerControl::with_close_receiver();
        let server = PeerSyncServer::spawn(
            Arc::clone(&provider) as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            Checksum256::ZERO,
        );
        let shared = Arc::clone(&server.shared);
        *provider.on_miss.lock().unwrap() = Some(Box::new(move || {
            shared.sync_request(SyncRequestMessage {
                start_block: 0,
                end_block: 0,
            });
            shared.sync_request(SyncRequestMessage {
                start_block: 7,
                end_block: 10,
            });
        }));
        server.sync_request(SyncRequestMessage {
            start_block: 6,
            end_block: 6,
        });
        for n in 7..=10 {
            assert_eq!(next_served(&mut out_rx).await, served_block(n));
        }
        assert!(!control.is_closing(), "the new range is not sent away");
    }

    /// PRR-048: Spring ignores `sync_request_message` and block `request_message`s on a
    /// transaction-only connection; a cancel is still honoured.
    #[tokio::test]
    async fn prr048_sync_server_ignores_block_requests_on_transaction_only_connection() {
        let chain_id = Checksum256::from_bytes([0x51; 32]);
        let provider = numbered_provider(chain_id);
        let (out_tx, mut out_rx) = PeerQueue::channel(4, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, _close_rx) = InboundPeerControl::with_close_receiver();
        let server = PeerSyncServer::spawn(
            Arc::clone(&provider) as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control,
            Checksum256::ZERO,
        );
        server.set_blocks_connection(false);
        server.set_peer_fork_db_root(1);
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 2,
        });
        server.request(&catch_up(Some(numbered_id(3)))).await;
        server
            .request(&nack_request(numbered_id(3), numbered_id(5)))
            .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(300), out_rx.recv())
                .await
                .is_err(),
            "a transaction-only connection is never served blocks"
        );
        // Switched back to a blocks connection (re-handshake): served again.
        server.set_blocks_connection(true);
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 2,
        });
        for n in 1..=2 {
            assert_eq!(next_served(&mut out_rx).await, served_block(n));
        }
    }

    /// PRR-049: transactions never crowd blocks and votes out of a peer's queues, and a peer
    /// whose consensus queue is full is disconnected (to resync) instead of silently missing
    /// the frame.
    #[test]
    fn prr049_consensus_frames_survive_tx_burst_and_lag_disconnects() {
        let registry = Arc::new(PeerRegistry::new());
        let guard = registry
            .try_register_outbound(Checksum256::from_bytes([0x55; 32]))
            .expect("outbound");
        let (cons_tx, mut cons_rx) = PeerQueue::channel(4, DEFAULT_PEER_CONSENSUS_QUEUE_BYTES);
        let (tx_tx, mut tx_rx) = PeerQueue::channel(8, DEFAULT_PEER_TX_QUEUE_BYTES);
        let (control, close_rx) = InboundPeerControl::with_close_receiver();
        guard.attach_queues(
            "192.0.2.1:9876".parse().unwrap(),
            cons_tx,
            tx_tx,
            PeerGossipPolicy::full(),
            control.clone(),
            true,
        );
        for i in 0..1_000u32 {
            registry.broadcast_tx_frame_except(i.to_le_bytes().to_vec(), None, None);
        }
        for i in 0..3u8 {
            assert_eq!(
                registry.broadcast_consensus_frame_except(vec![i], None, None),
                1
            );
        }
        let stats = registry.stats();
        assert_eq!(stats.consensus_frames_dropped, 0, "{stats:?}");
        assert_eq!(stats.tx_frames_dropped, 1_000 - 8, "{stats:?}");
        for i in 0..3u8 {
            assert_eq!(cons_rx.try_recv().unwrap().as_bytes(), [i]);
        }
        let mut txs = 0;
        while tx_rx.try_recv().is_ok() {
            txs += 1;
        }
        assert_eq!(txs, 8);
        assert!(!control.is_closing());

        // Excluding the source session skips it without penalty.
        assert_eq!(
            registry.broadcast_consensus_frame_except(vec![9], None, Some(guard.token())),
            0
        );

        // Fill the consensus queue: the next block disconnects the lagging peer.
        for i in 0..4u8 {
            registry.broadcast_consensus_frame_except(vec![i], None, None);
        }
        assert_eq!(
            registry.broadcast_consensus_frame_except(vec![0xFF], None, None),
            0
        );
        assert!(control.is_closing());
        assert_eq!(control.close_cause(), PeerCloseCause::ConsensusLag);
        assert!(close_rx.borrow().is_some());
        let stats = registry.stats();
        assert_eq!(stats.consensus_frames_dropped, 1, "{stats:?}");
        assert_eq!(stats.consensus_lag_disconnects, 1, "{stats:?}");
    }

    /// Raw `signed_block` numbered `num` (its `previous` id encodes `num - 1`); it never
    /// validates, which is the point of the tests using it.
    fn raw_block_numbered(num: u32) -> Vec<u8> {
        let sb = antelope_primitives::SignedBlock {
            signed_header: antelope_primitives::SignedBlockHeader {
                header: antelope_primitives::BlockHeader {
                    timestamp: antelope_primitives::BlockSlot::new(num),
                    producer: std::str::FromStr::from_str("eosio").unwrap(),
                    confirmed: 0,
                    previous: numbered_id(num - 1),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 1 << 31,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                producer_signature: WireSignature::K1([0x1F; 65]),
            },
            transactions: Vec::new(),
            block_extensions: Vec::new(),
        };
        assert_eq!(sb.block_num(), num);
        sb.to_fc_bytes().unwrap()
    }

    /// Handshake as `node_id` advertising `head`, with `p2p_address` and `generation`.
    fn handshake_msg(
        chain_id: Checksum256,
        node_id: Checksum256,
        head: u32,
        p2p_address: &str,
        generation: i16,
    ) -> NetMessage {
        let mut hs = HandshakeMessage::new_full_node(
            chain_id,
            node_id,
            0,
            Checksum256::ZERO,
            head,
            Checksum256::ZERO,
            generation,
        );
        hs.p2p_address = p2p_address.to_owned();
        NetMessage::Handshake(Box::new(hs))
    }

    /// PRR-048: sync progress from an inbound source counts only blocks the runtime validated.
    /// A live relay above the requested range is decoded and forwarded, but until it is
    /// validated it neither completes the range nor counts as progress; a validated block at
    /// the end of the range does. Before, `received_hi` was raised on decode, so the relay made
    /// the driver ask for the next chunk at once although nothing of the range had arrived.
    #[tokio::test]
    async fn prr048_inbound_sync_progress_counts_validated_blocks_only() {
        let chain_id = Checksum256::from_bytes([0x52; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 10,
            lib_block_id: Checksum256::ZERO,
            head_block_num: 10,
            head_block_id: Checksum256::ZERO,
        });
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.sync_from_inbound_peers = true;
        cfg.max_sync_batch_blocks = 8;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind server");
        let (mut rx, mut tx) = handshake_as(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x36; 32]),
            40,
        )
        .await
        .expect("peer");
        let sr = next_sync_request(&mut rx, Duration::from_secs(3))
            .await
            .expect("asked for blocks");
        assert_eq!((sr.start_block, sr.end_block), (11, 18));

        // A live relay of block #30, far above the requested range.
        let frame = encode_raw_variant_frame(7, &raw_block_numbered(30), DEFAULT_MAX_FRAME_BYTES)
            .expect("frame");
        tx.send_raw_frame(&frame, IO).await.expect("relay block");
        let peer = loop {
            match tokio::time::timeout(IO, events.recv()).await {
                Ok(Some(InboundP2pEvent::SignedBlock { block, peer, .. })) => {
                    assert_eq!(block.block_num(), 30);
                    break peer;
                }
                Ok(Some(_)) => {}
                other => panic!("block event expected, got {other:?}"),
            }
        };
        assert!(
            next_sync_request(&mut rx, Duration::from_millis(1_500))
                .await
                .is_none(),
            "an unvalidated relay above the range is not the range arriving"
        );

        // The runtime validated the last block of the range: the next chunk is requested.
        peer.note_block_validated(18);
        let sr = next_sync_request(&mut rx, Duration::from_secs(3))
            .await
            .expect("next chunk requested");
        assert_eq!((sr.start_block, sr.end_block), (19, 26));
        handle.shutdown();
    }

    /// PRR-048: Spring's `is_blocks_connection`. A transaction-only (`:trx`) inbound peer is
    /// never asked for blocks and its `sync_request_message`s are ignored; a re-handshake that
    /// switches it to a blocks connection starts syncing from it, and one that switches it back
    /// stops (cancelling the range and freeing the sync source role for another peer). Before,
    /// the mode was only looked at on the first handshake and requests were always served.
    #[tokio::test]
    async fn prr048_inbound_rehandshake_switches_transaction_only_mode() {
        let chain_id = Checksum256::from_bytes([0x53; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        for n in 1..=10u32 {
            provider.insert_block(n, numbered_id(n), vec![n as u8; 8]);
        }
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.sync_from_inbound_peers = true;
        cfg.max_sync_batch_blocks = 8;
        let handle = bind(cfg, provider).await;
        let addr = handle.local_addr();
        let node_id = Checksum256::from_bytes([0x37; 32]);
        let mut client = P2pClient::connect_full_node_with_node_id(
            &addr.to_string(),
            node_id,
            IO,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        client
            .send_message(
                &handshake_msg(chain_id, node_id, 40, "192.0.2.1:9876:trx - 3737373", 1),
                IO,
            )
            .await
            .expect("handshake");
        let (mut rx, mut tx) = client.into_split();
        tx.request_sync_blocks(1, 2, IO)
            .await
            .expect("sync request");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1_500);
        while let Ok((msg, _)) = rx
            .recv_message_with_raw(deadline.saturating_duration_since(tokio::time::Instant::now()))
            .await
        {
            assert!(
                !matches!(msg, NetMessage::SyncRequest(_) | NetMessage::SignedBlock(_)),
                "transaction-only peer: neither asked for nor served blocks, got {msg:?}"
            );
        }

        // Re-handshake as a blocks connection: it becomes the sync source.
        tx.send_message(
            &handshake_msg(chain_id, node_id, 40, "192.0.2.1:9876 - 3737373", 2),
            IO,
        )
        .await
        .expect("re-handshake");
        let sr = next_sync_request(&mut rx, Duration::from_secs(3))
            .await
            .expect("blocks connection is asked for blocks");
        assert_eq!((sr.start_block, sr.end_block), (11, 18));

        // Back to transaction-only: the range is cancelled and another peer takes over.
        tx.send_message(
            &handshake_msg(chain_id, node_id, 40, "192.0.2.1:9876:trx - 3737373", 3),
            IO,
        )
        .await
        .expect("re-handshake");
        let cancel = next_sync_request(&mut rx, Duration::from_secs(3))
            .await
            .expect("range cancelled");
        assert_eq!(cancel.end_block, 0);
        let (mut other_rx, _other_tx) =
            handshake_as(addr, chain_id, Checksum256::from_bytes([0x38; 32]), 40)
                .await
                .expect("other peer");
        let sr = next_sync_request(&mut other_rx, Duration::from_secs(3))
            .await
            .expect("another peer becomes the sync source");
        assert_eq!((sr.start_block, sr.end_block), (11, 18));
        assert!(
            next_sync_request(&mut rx, Duration::from_millis(800))
                .await
                .is_none(),
            "the transaction-only peer is not asked again"
        );
        handle.shutdown();
    }

    /// PRR-048: when our `node_id` is lower, one node can hold an inbound connection and our
    /// outbound session at once (Spring's tie-break keeps both). A frame received on one of
    /// them is not echoed back to that node on the other. Before, only the connection the
    /// frame came from was skipped.
    #[test]
    fn prr048_gossip_excludes_every_connection_of_the_source_node() {
        let registry = Arc::new(PeerRegistry::new());
        registry.set_local_node_id(Checksum256::from_bytes([0x01; 32]));
        let twin = Checksum256::from_bytes([0x80; 32]);
        let other = Checksum256::from_bytes([0x90; 32]);

        let outbound = registry.try_register_outbound(twin).expect("outbound");
        let (out_cons, mut out_cons_rx) = PeerQueue::channel(8, DEFAULT_PEER_CONSENSUS_QUEUE_BYTES);
        let (out_tx, mut out_tx_rx) = PeerQueue::channel(8, DEFAULT_PEER_TX_QUEUE_BYTES);
        let (out_control, _out_close) = InboundPeerControl::with_close_receiver();
        outbound.attach_queues(
            "192.0.2.10:9876".parse().unwrap(),
            out_cons,
            out_tx,
            PeerGossipPolicy::full(),
            out_control,
            true,
        );

        let inbound_addr: SocketAddr = "192.0.2.10:40000".parse().unwrap();
        let (in_control, _in_close) = InboundPeerControl::with_close_receiver();
        let inbound_id = registry
            .reserve_inbound_node(twin, Checksum256::from_bytes([0x01; 32]), &in_control)
            .expect("Spring tie-break keeps the inbound twin");
        let (in_cons, mut in_cons_rx) = PeerQueue::channel(8, DEFAULT_PEER_CONSENSUS_QUEUE_BYTES);
        let (in_tx, mut in_tx_rx) = PeerQueue::channel(8, DEFAULT_PEER_TX_QUEUE_BYTES);
        registry.activate_inbound_peer(
            inbound_id,
            inbound_addr,
            twin,
            in_cons,
            in_tx,
            PeerGossipPolicy::full(),
            in_control,
            true,
        );

        let third = registry.try_register_outbound(other).expect("third peer");
        let (third_cons, mut third_cons_rx) =
            PeerQueue::channel(8, DEFAULT_PEER_CONSENSUS_QUEUE_BYTES);
        let (third_tx, mut third_tx_rx) = PeerQueue::channel(8, DEFAULT_PEER_TX_QUEUE_BYTES);
        let (third_control, _third_close) = InboundPeerControl::with_close_receiver();
        third.attach_queues(
            "192.0.2.11:9876".parse().unwrap(),
            third_cons,
            third_tx,
            PeerGossipPolicy::full(),
            third_control,
            true,
        );

        // A block from the twin's inbound connection reaches only the third peer.
        assert_eq!(
            registry.broadcast_consensus_frame_except(vec![1], Some(inbound_addr), None),
            1
        );
        assert!(
            out_cons_rx.try_recv().is_err(),
            "not echoed on the outbound twin"
        );
        assert!(in_cons_rx.try_recv().is_err());
        assert_eq!(third_cons_rx.try_recv().unwrap().as_bytes(), [1]);

        // A vote or transaction from the twin's outbound session: same.
        assert_eq!(
            registry.broadcast_consensus_frame_except(vec![2], None, Some(outbound.token())),
            1
        );
        assert!(
            in_cons_rx.try_recv().is_err(),
            "not echoed on the inbound twin"
        );
        assert_eq!(third_cons_rx.try_recv().unwrap().as_bytes(), [2]);
        assert_eq!(
            registry.broadcast_tx_frame_except(vec![3], None, Some(outbound.token())),
            1
        );
        assert!(in_tx_rx.try_recv().is_err());
        assert!(out_tx_rx.try_recv().is_err());
        assert_eq!(third_tx_rx.try_recv().unwrap().as_bytes(), [3]);

        // Our own frames still reach both twins.
        assert_eq!(
            registry.broadcast_consensus_frame_except(vec![4], None, None),
            3
        );
    }

    fn request_blocks(mode: IdListMode, ids: Vec<Checksum256>) -> RequestMessage {
        RequestMessage {
            req_trx: crate::p2p::SelectIds::default(),
            req_blocks: crate::p2p::SelectIds {
                mode,
                pending: 0,
                ids,
            },
        }
    }

    /// `request_message{catch_up, [head_id]}` as Spring's `verify_catchup` sends it.
    fn catch_up(head_id: Option<Checksum256>) -> RequestMessage {
        request_blocks(IdListMode::CatchUp, head_id.into_iter().collect())
    }

    /// `request_message{normal, [req_id, peer_head_id]}` as Spring sends after a `block_nack`.
    fn nack_request(req_id: Checksum256, peer_head_id: Checksum256) -> RequestMessage {
        request_blocks(IdListMode::Normal, vec![req_id, peer_head_id])
    }

    /// Serving routine over blocks `1..=10` (head #10, LIB #2) and its output queue.
    fn request_server(
        chain_id: Checksum256,
    ) -> (
        PeerSyncServer,
        mpsc::Receiver<OutFrame>,
        InboundPeerControl,
        watch::Receiver<Option<GoAwayReason>>,
    ) {
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        for n in 1..=10u32 {
            provider.insert_block(n, numbered_id(n), vec![n as u8; 8]);
        }
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 2,
            lib_block_id: numbered_id(2),
            head_block_num: 10,
            head_block_id: numbered_id(10),
        });
        let (out_tx, out_rx) = PeerQueue::channel(4, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, close_rx) = InboundPeerControl::with_close_receiver();
        let server = PeerSyncServer::spawn(
            provider as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            Checksum256::from_bytes([0x02; 32]),
        );
        (server, out_rx, control, close_rx)
    }

    async fn assert_served_then_quiet(rx: &mut mpsc::Receiver<OutFrame>, blocks: &[u32]) {
        for &n in blocks {
            let frame = next_served(rx).await;
            assert_eq!(
                frame,
                served_block(n),
                "expected block #{n}, got {:?}",
                NetMessage::decode_payload(&frame)
            );
        }
        if let Ok(Some(frame)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            panic!(
                "nothing more expected, got {:?}",
                NetMessage::decode_payload(&frame.as_bytes()[4..])
            );
        }
    }

    /// Review (blocking): `request_message` is served with Spring's semantics
    /// (`handle_message(request_message)`, `blk_send_branch`). A `catch_up` for the peer's head
    /// serves the branch from the block after it through our head, in order, never a
    /// `block_nack`; a `normal` request with the requested id and the peer's head id is served
    /// with Spring's exact argument order (see (b) below) through our head. Before, each id was answered with that one block or a `block_nack`, so a Spring
    /// peer behind us could never head-catch-up from us.
    #[tokio::test]
    async fn prr049_request_message_serves_spring_branches() {
        let chain_id = Checksum256::from_bytes([0x5E; 32]);

        // (a) catch_up for the peer's head #5 while ours is #10: #6..=#10, in order.
        let (server, mut out_rx, control, _close) = request_server(chain_id);
        server.set_peer_fork_db_root(3);
        server.request(&catch_up(Some(numbered_id(5)))).await;
        assert_served_then_quiet(&mut out_rx, &[6, 7, 8, 9, 10]).await;
        // A catch_up with no id starts after the peer's LIB.
        server.request(&catch_up(None)).await;
        assert_served_then_quiet(&mut out_rx, &[4, 5, 6, 7, 8, 9, 10]).await;
        // A peer head on another fork (different id at #5): from the peer's LIB too.
        let mut forked = numbered_id(5);
        forked.0[31] = 0xF0;
        server.request(&catch_up(Some(forked))).await;
        assert_served_then_quiet(&mut out_rx, &[4, 5, 6, 7, 8, 9, 10]).await;
        assert!(!control.is_closing());

        // (b) normal [req_id, peer_head_id]: Spring's `handle_message(request_message)` calls
        // `blk_send_branch_from_nack_request(ids[0], ids[1])`, whose parameters are
        // `(msg_head_id, req_id)`: the fork check runs on `ids[0]` and the range starts at the
        // number of `ids[1]`. [#7 on our branch, #9]: #9..=#10.
        server
            .request(&nack_request(numbered_id(7), numbered_id(9)))
            .await;
        assert_served_then_quiet(&mut out_rx, &[9, 10]).await;
        // [#7 not on our branch, #9]: from our LIB #2 (Spring treats an unknown or forked
        // `msg_head_id` as on a fork).
        let mut forked7 = numbered_id(7);
        forked7.0[31] = 0xF0;
        server.request(&nack_request(forked7, numbered_id(9))).await;
        assert_served_then_quiet(&mut out_rx, &[2, 3, 4, 5, 6, 7, 8, 9, 10]).await;
        server
            .request(&nack_request(
                Checksum256::from_bytes([0xEE; 32]),
                numbered_id(9),
            ))
            .await;
        assert_served_then_quiet(&mut out_rx, &[2, 3, 4, 5, 6, 7, 8, 9, 10]).await;
        assert!(!control.is_closing());

        // A catch_up while a range is in progress that it already covers changes nothing.
        server.sync_request(SyncRequestMessage {
            start_block: 1,
            end_block: 10,
        });
        server.request(&catch_up(Some(numbered_id(1)))).await;
        assert_served_then_quiet(&mut out_rx, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).await;

        // Without a handshake root (0), Spring ignores a catch_up.
        let (server, mut out_rx, control, _close) = request_server(chain_id);
        server.request(&catch_up(Some(numbered_id(5)))).await;
        assert_served_then_quiet(&mut out_rx, &[]).await;
        assert!(!control.is_closing());

        // A catch_up for a block we do not know: go_away(benign_other), then closed.
        let mut unknown = [0u8; 32];
        unknown[..4].copy_from_slice(&15u32.to_be_bytes());
        server.set_peer_fork_db_root(3);
        server
            .request(&catch_up(Some(Checksum256::from_bytes(unknown))))
            .await;
        let msg = NetMessage::decode_payload(&next_served(&mut out_rx).await).unwrap();
        assert!(
            matches!(
                msg,
                NetMessage::GoAway(GoAwayMessage {
                    reason: GoAwayReason::BenignOther,
                    ..
                })
            ),
            "{msg:?}"
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while !control.is_closing() {
            assert!(Instant::now() < deadline, "not closed");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(control.close_cause(), PeerCloseCause::SyncUnavailable);
    }

    /// Review (blocking): blocks of a catch-up or `block_nack` range that we lack (a fork switch
    /// in progress) end the range silently, as Spring does; only a `sync_request_message`
    /// range ends with `go_away(benign_other)`. With our head at `0`, a catch_up is answered with
    /// Spring's empty `normal` notice.
    #[tokio::test]
    async fn prr049_request_message_ranges_end_silently_and_empty_head_gets_notice() {
        let chain_id = Checksum256::from_bytes([0x5F; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        for n in (1..=5u32).chain(7..=10) {
            provider.insert_block(n, numbered_id(n), vec![n as u8; 8]);
        }
        let (out_tx, mut out_rx) = PeerQueue::channel(4, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, _close) = InboundPeerControl::with_close_receiver();
        let server = PeerSyncServer::spawn(
            Arc::clone(&provider) as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            Checksum256::ZERO,
        );
        server.set_peer_fork_db_root(1);
        server.request(&catch_up(Some(numbered_id(3)))).await;
        assert_served_then_quiet(&mut out_rx, &[4, 5]).await;
        assert!(!control.is_closing(), "a catch-up gap is not a go_away");
        // The connection keeps serving later requests.
        server
            .request(&nack_request(numbered_id(8), numbered_id(8)))
            .await;
        assert_served_then_quiet(&mut out_rx, &[8, 9, 10]).await;
        assert!(!control.is_closing());

        // Our head at 0: notice{known_blocks: normal, pending 0}.
        let empty = Arc::new(InMemoryBlockProvider::new(chain_id));
        let (out_tx, mut out_rx) = PeerQueue::channel(4, DEFAULT_PEER_SYNC_QUEUE_BYTES);
        let (control, _close) = InboundPeerControl::with_close_receiver();
        let server = PeerSyncServer::spawn(
            empty as Arc<dyn BlockProvider>,
            out_tx,
            DEFAULT_MAX_FRAME_BYTES,
            control.clone(),
            Checksum256::ZERO,
        );
        server.set_peer_fork_db_root(1);
        server.request(&catch_up(Some(numbered_id(3)))).await;
        match NetMessage::decode_payload(&next_served(&mut out_rx).await).unwrap() {
            NetMessage::Notice(notice) => {
                assert_eq!(notice.known_blocks.mode, IdListMode::Normal);
                assert_eq!(notice.known_blocks.pending, 0);
                assert!(notice.known_blocks.ids.is_empty());
            }
            other => panic!("expected a notice, got {other:?}"),
        }
        assert!(!control.is_closing());
    }

    /// Spring `blk_send_branch` merging, on the range state alone.
    #[test]
    fn prr049_send_branch_merges_like_spring() {
        let mut st = SyncServeState::default();
        assert!(st.send_branch(5, 3, 10, PeerSyncType::PeerCatchup));
        assert_eq!(
            st.requested,
            Some(PeerRequested {
                start: 6,
                end: 10,
                last: 5,
                sync_type: PeerSyncType::PeerCatchup
            })
        );
        // Covered by the range in progress: nothing to do.
        assert!(!st.send_branch(5, 3, 10, PeerSyncType::PeerCatchup));
        // Our head moved: the end is raised from where the peer asked.
        assert!(st.send_branch(5, 3, 12, PeerSyncType::PeerCatchup));
        assert_eq!(
            st.requested.map(|r| (r.start, r.end, r.last)),
            Some((6, 12, 5))
        );
        // A block_nack range of 100 blocks or more is invalid and resets.
        let mut st = SyncServeState::default();
        assert!(!st.send_branch(0, 0, 200, PeerSyncType::BlockNack));
        assert_eq!(st.requested, None);
        // Spring's unsigned `--n` of 0 wraps and yields an invalid range.
        assert!(!st.send_branch(0u32.wrapping_sub(1), 0, 10, PeerSyncType::BlockNack));
        assert_eq!(st.requested, None);
    }

    /// Review (blocking): Spring closes a connection (without a `go_away_message`) that sends a
    /// `request_message` with more than two block ids, a `normal` block request that is not
    /// `[req_id, peer_head_id]`, or a transaction request. Before, up to `max_batch` ids were
    /// queued and each one answered.
    #[tokio::test]
    async fn prr049_invalid_request_messages_close_the_connection() {
        let chain_id = Checksum256::from_bytes([0x60; 32]);
        for (what, req) in [
            (
                "three block ids",
                request_blocks(
                    IdListMode::CatchUp,
                    vec![numbered_id(3), numbered_id(4), numbered_id(5)],
                ),
            ),
            (
                "normal with one id",
                request_blocks(IdListMode::Normal, vec![numbered_id(3)]),
            ),
            (
                "transaction ids with mode none",
                RequestMessage {
                    req_trx: crate::p2p::SelectIds {
                        mode: IdListMode::None,
                        pending: 0,
                        ids: vec![Checksum256::from_bytes([0x11; 32])],
                    },
                    req_blocks: crate::p2p::SelectIds::default(),
                },
            ),
            (
                "transaction mode normal",
                RequestMessage {
                    req_trx: crate::p2p::SelectIds {
                        mode: IdListMode::Normal,
                        pending: 0,
                        ids: Vec::new(),
                    },
                    req_blocks: crate::p2p::SelectIds::default(),
                },
            ),
        ] {
            let (server, mut out_rx, control, _close) = request_server(chain_id);
            server.set_peer_fork_db_root(3);
            server.request(&req).await;
            assert!(control.is_closing(), "{what}: closed");
            assert_eq!(
                control.close_cause(),
                PeerCloseCause::InvalidRequest,
                "{what}"
            );
            assert_served_then_quiet(&mut out_rx, &[]).await;
        }
        // Mode none for both, without ids: valid, nothing to do.
        let (server, mut out_rx, control, _close) = request_server(chain_id);
        server
            .request(&request_blocks(IdListMode::None, Vec::new()))
            .await;
        assert!(!control.is_closing());
        assert_served_then_quiet(&mut out_rx, &[]).await;

        // Over the wire: the listener closes the connection without a go_away.
        let provider = numbered_provider(chain_id);
        let handle = bind(
            P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id),
            provider,
        )
        .await;
        let (mut rx, mut tx) = handshake_as(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x61; 32]),
            0,
        )
        .await
        .expect("peer");
        tx.send_message(
            &NetMessage::Request(request_blocks(
                IdListMode::CatchUp,
                vec![numbered_id(3), numbered_id(4), numbered_id(5)],
            )),
            IO,
        )
        .await
        .expect("send request");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::GoAway(ga), _)) => panic!("go_away {:?}", ga.reason),
                Ok((NetMessage::SignedBlock(_), _)) => panic!("nothing is served"),
                Ok(_) => {}
                Err(P2pError::Closed | P2pError::Io(_)) => break,
                Err(e) => panic!("connection not closed: {e:?}"),
            }
        }
        handle.shutdown();
    }

    /// Sends a ping and reads until its reply, returning every handshake received meanwhile.
    /// The listener handles frames in order, so everything sent before the ping is handled.
    async fn handshakes_until_ping_reply(rx: &mut P2pReadHalf, tx: &mut P2pWriteHalf) -> usize {
        let org = tx.send_time_ping(IO).await.expect("ping");
        let deadline = tokio::time::Instant::now() + IO;
        let mut handshakes = 0;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org == org => return handshakes,
                Ok((NetMessage::Handshake(_), _)) => handshakes += 1,
                Ok((NetMessage::GoAway(ga), _)) => panic!("go_away {:?}", ga.reason),
                Ok(_) => {}
                Err(e) => panic!("connection lost: {e:?}"),
            }
        }
    }

    fn rehandshake(
        chain_id: Checksum256,
        node_id: Checksum256,
        root: u32,
        head: u32,
        generation: i16,
    ) -> NetMessage {
        let mut hs = HandshakeMessage::new_full_node(
            chain_id,
            node_id,
            root,
            Checksum256::ZERO,
            head,
            Checksum256::ZERO,
            generation,
        );
        hs.p2p_address = "192.0.2.5:9876 - 5151515".to_owned();
        NetMessage::Handshake(Box::new(hs))
    }

    async fn expect_block(rx: &mut P2pReadHalf, n: u32) {
        let (msg, _) = rx.recv_message_with_raw(IO).await.unwrap();
        assert!(
            matches!(&msg, NetMessage::SignedBlock(b) if b.block_num() == n),
            "expected block #{n}, got {msg:?}"
        );
    }

    #[tokio::test]
    async fn single_source_catchup_refreshes_old_head_then_resumes_live_blocks() {
        let chain_id = Checksum256::from_bytes([0x37; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        for n in 1..=20 {
            provider.insert_block(n, numbered_id(n), raw_block_numbered(n));
        }
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let (handle, _events) = P2pServer::bind(cfg, provider.clone()).await.unwrap();
        let mut client = P2pClient::connect_full_node_with_node_id(
            &handle.local_addr().to_string(),
            Checksum256::from_bytes([0x38; 32]),
            IO,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let old = client
            .handshake(chain_id, 0, Checksum256::ZERO, 0, Checksum256::ZERO, IO)
            .await
            .unwrap();
        assert_eq!(old.fork_db_head_num, 20);
        let (mut rx, mut tx) = client.into_split();
        replies_until_ping_reply(&mut rx, &mut tx).await;
        tx.request_sync_blocks(1, 10, IO).await.unwrap();
        for n in 1..=10 {
            expect_block(&mut rx, n).await;
        }

        // The source advances during catch-up and then goes quiet. No further
        // broadcast or second peer can tell the requester about the missing tail.
        for n in 21..=35 {
            provider.insert_block(n, numbered_id(n), raw_block_numbered(n));
        }
        tx.request_sync_blocks(11, old.fork_db_head_num, IO)
            .await
            .unwrap();
        for n in 11..=20 {
            expect_block(&mut rx, n).await;
        }
        let (NetMessage::Handshake(fresh), _) = rx
            .recv_message_with_raw(IO)
            .await
            .expect("the old range drained without a head refresh")
        else {
            panic!("expected a fresh handshake");
        };
        assert!(fresh.generation > old.generation);
        assert_eq!(fresh.fork_db_head_num, 35);
        assert_eq!(fresh.fork_db_head_id, numbered_id(35));
        tx.request_sync_blocks(21, fresh.fork_db_head_num, IO)
            .await
            .unwrap();
        for n in 21..=35 {
            expect_block(&mut rx, n).await;
        }
        assert!(replies_until_ping_reply(&mut rx, &mut tx).await.is_empty());
        for n in 36..=48 {
            provider.insert_block(n, numbered_id(n), raw_block_numbered(n));
            assert_eq!(handle.broadcast_raw_signed_block(raw_block_numbered(n)), 1);
            expect_block(&mut rx, n).await;
        }
        handle.wait_stopped().await;
    }

    #[tokio::test]
    async fn live_block_skips_only_the_lagging_peer_until_it_rehandshakes() {
        let chain_id = Checksum256::from_bytes([0x34; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        for n in 101..=200 {
            provider.insert_block(n, numbered_id(n), raw_block_numbered(n));
        }
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 4990,
            lib_block_id: numbered_id(4990),
            head_block_num: 4999,
            head_block_id: numbered_id(4999),
        });
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let (handle, _events) = P2pServer::bind(cfg, provider).await.unwrap();
        let addr = handle.local_addr();
        let id = Checksum256::from_bytes([0x35; 32]);
        let (mut behind, mut tx) = handshake_as(addr, chain_id, id, 100).await.unwrap();
        let (mut live, mut live_tx) =
            handshake_as(addr, chain_id, Checksum256::from_bytes([0x36; 32]), 4999)
                .await
                .unwrap();
        let replies = replies_until_ping_reply(&mut behind, &mut tx).await;
        assert!(matches!(replies.as_slice(), [NetMessage::Notice(n)]
            if n.known_blocks.mode == IdListMode::LastIrrCatchUp && n.known_blocks.pending == 4999));
        replies_until_ping_reply(&mut live, &mut live_tx).await;

        assert_eq!(
            handle.broadcast_raw_signed_block(raw_block_numbered(5000)),
            1
        );
        expect_block(&mut live, 5000).await;
        tx.request_sync_blocks(101, 200, IO).await.unwrap();
        for n in 101..=200 {
            expect_block(&mut behind, n).await;
        }
        // Finishing a historical chunk is not catching up to the live chain.
        assert_eq!(
            handle.broadcast_raw_signed_block(raw_block_numbered(5001)),
            1
        );
        expect_block(&mut live, 5001).await;
        tx.send_message(&rehandshake(chain_id, id, 4990, 5001, 2), IO)
            .await
            .unwrap();
        assert!(
            replies_until_ping_reply(&mut behind, &mut tx)
                .await
                .is_empty()
        );
        // Both receive-only peers stay current beyond the initial handshake margin.
        for n in 5002..=5020 {
            assert_eq!(handle.broadcast_raw_signed_block(raw_block_numbered(n)), 2);
            expect_block(&mut behind, n).await;
            expect_block(&mut live, n).await;
        }
        assert_eq!(handle.stats().consensus_frames_dropped, 0);
        handle.wait_stopped().await;
    }

    /// Review (blocking): the listener answered every re-handshake with its own handshake. A
    /// Spring peer that is LIB-syncing re-handshakes whenever it gets one from us
    /// (`recv_handshake` case 1), so the two looped at round-trip speed for the whole sync and
    /// the rate limit eventually sent the Spring peer away. Like Spring, a re-handshake is now
    /// answered only when we are behind the peer's LIB, throttled like `populate_handshake`.
    #[tokio::test]
    async fn prr048_rehandshakes_are_answered_only_when_behind_the_peer_lib() {
        let chain_id = Checksum256::from_bytes([0x62; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 100,
            lib_block_id: numbered_id(100),
            head_block_num: 110,
            head_block_id: numbered_id(110),
        });
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 1_000_000;
        let handle = bind(cfg, provider).await;
        let node_id = Checksum256::from_bytes([0x51; 32]);
        let mut client = P2pClient::connect_full_node_with_node_id(
            &handle.local_addr().to_string(),
            node_id,
            IO,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        client
            .send_message(&rehandshake(chain_id, node_id, 0, 5, 1), IO)
            .await
            .expect("handshake");
        let (mut rx, mut tx) = client.into_split();
        assert_eq!(
            handshakes_until_ping_reply(&mut rx, &mut tx).await,
            1,
            "the first handshake is answered"
        );

        // A peer below our LIB re-handshaking over and over: never answered with a handshake
        // (it gets Spring's case 2 notice instead), never cut off.
        for generation in 2..=650i16 {
            tx.send_message(&rehandshake(chain_id, node_id, 0, 5, generation), IO)
                .await
                .expect("re-handshake");
        }
        assert_eq!(handshakes_until_ping_reply(&mut rx, &mut tx).await, 0);

        // A peer whose LIB is above our head: answered (Spring case 1), each time once the
        // `populate_handshake` delay has passed.
        for generation in [651i16, 652] {
            tokio::time::sleep(HANDSHAKE_RESEND_DELAY * 2).await;
            tx.send_message(&rehandshake(chain_id, node_id, 200, 210, generation), IO)
                .await
                .expect("re-handshake");
            assert_eq!(handshakes_until_ping_reply(&mut rx, &mut tx).await, 1);
        }
        handle.shutdown();
    }

    /// Sends a ping and returns every handshake, notice and request received until its reply.
    async fn replies_until_ping_reply(
        rx: &mut P2pReadHalf,
        tx: &mut P2pWriteHalf,
    ) -> Vec<NetMessage> {
        let org = tx.send_time_ping(IO).await.expect("ping");
        let deadline = tokio::time::Instant::now() + IO;
        let mut replies = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org == org => return replies,
                Ok((msg @ (NetMessage::Handshake(_) | NetMessage::Notice(_)), _))
                | Ok((msg @ NetMessage::Request(_), _)) => replies.push(msg),
                Ok((NetMessage::GoAway(ga), _)) => panic!("go_away {:?}", ga.reason),
                Ok(_) => {}
                Err(e) => panic!("connection lost: {e:?}"),
            }
        }
    }

    /// Review (blocking): a re-handshake from a peer behind us got no answer at all, where
    /// Spring `sync_manager::recv_handshake` sends a `notice_message`: `last_irr_catch_up` with
    /// our LIB when the peer's head is below our LIB (case 2), which a Spring peer LIB-syncing
    /// from us needs to learn its next target (without it, it stalls and disconnects once per
    /// catch-up phase), and `catch_up` with our head when we are at or ahead of the peer's head
    /// (case 4), plus a `catch_up` request when its head is not on our branch (case 4.1).
    #[tokio::test]
    async fn prr048_rehandshakes_from_peers_behind_us_get_spring_notices() {
        let chain_id = Checksum256::from_bytes([0x63; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 100,
            lib_block_id: numbered_id(100),
            head_block_num: 110,
            head_block_id: numbered_id(110),
        });
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let handle = bind(cfg, Arc::clone(&provider)).await;
        let node_id = Checksum256::from_bytes([0x53; 32]);
        let mut client = P2pClient::connect_full_node_with_node_id(
            &handle.local_addr().to_string(),
            node_id,
            IO,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        client
            .send_message(&rehandshake(chain_id, node_id, 0, 5, 1), IO)
            .await
            .expect("handshake");
        let (mut rx, mut tx) = client.into_split();
        let first = replies_until_ping_reply(&mut rx, &mut tx).await;
        assert!(
            matches!(
                first.as_slice(),
                [NetMessage::Handshake(_), NetMessage::Notice(n)]
                    if n.known_trx.mode == IdListMode::LastIrrCatchUp
            ),
            "the first handshake is answered with ours, then the case 2 notice: {first:?}"
        );
        let earliest = make_block_id(provider.earliest_available_block_num());

        // Case 2: the peer's head (5) is below our LIB (100) by more than min_blocks_distance.
        tx.send_message(&rehandshake(chain_id, node_id, 0, 5, 2), IO)
            .await
            .expect("re-handshake");
        let replies = replies_until_ping_reply(&mut rx, &mut tx).await;
        let [NetMessage::Notice(notice)] = replies.as_slice() else {
            panic!("expected exactly one notice and no handshake: {replies:?}");
        };
        assert_eq!(notice.known_trx.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_trx.pending, 100);
        assert!(notice.known_trx.ids.is_empty());
        assert_eq!(notice.known_blocks.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_blocks.pending, 110);
        assert_eq!(notice.known_blocks.ids, vec![numbered_id(110), earliest]);

        // Case 4: the peer's head (109) is within min_blocks_distance of our LIB and at or below
        // our head; its head id is not on our branch (4.1).
        tx.send_message(&rehandshake(chain_id, node_id, 0, 109, 3), IO)
            .await
            .expect("re-handshake");
        let replies = replies_until_ping_reply(&mut rx, &mut tx).await;
        let [NetMessage::Notice(notice), NetMessage::Request(request)] = replies.as_slice() else {
            panic!("expected a notice and a catch_up request, no handshake: {replies:?}");
        };
        assert_eq!(notice.known_trx, SelectIds::default());
        assert_eq!(notice.known_blocks.mode, IdListMode::CatchUp);
        assert_eq!(notice.known_blocks.pending, 110);
        assert_eq!(notice.known_blocks.ids, vec![numbered_id(110), earliest]);
        assert_eq!(request.req_blocks.mode, IdListMode::CatchUp);
        assert!(request.req_blocks.ids.is_empty());
        assert_eq!(request.req_trx.mode, IdListMode::None);

        // Case 0 (same head) and case 3 (the peer is ahead of us): nothing.
        let mut same = HandshakeMessage::new_full_node(
            chain_id,
            node_id,
            100,
            numbered_id(100),
            110,
            numbered_id(110),
            4,
        );
        same.p2p_address = "192.0.2.5:9876 - 5353535".to_owned();
        tx.send_message(&NetMessage::Handshake(Box::new(same)), IO)
            .await
            .expect("re-handshake");
        tx.send_message(&rehandshake(chain_id, node_id, 100, 120, 5), IO)
            .await
            .expect("re-handshake");
        let replies = replies_until_ping_reply(&mut rx, &mut tx).await;
        assert!(replies.is_empty(), "{replies:?}");
        handle.shutdown();
    }

    /// Connects to `addr`, sends a first-generation handshake with `network_version` from a
    /// peer whose head (5) is far below the listener's LIB, and returns every handshake, notice
    /// and request the listener sent until the reply to a ping sent after it.
    async fn first_handshake_replies(
        addr: SocketAddr,
        chain_id: Checksum256,
        node_id: Checksum256,
        network_version: u16,
    ) -> Vec<NetMessage> {
        let mut client = P2pClient::connect_full_node_with_node_id(
            &addr.to_string(),
            node_id,
            IO,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .expect("connect");
        let NetMessage::Handshake(mut hs) = rehandshake(chain_id, node_id, 0, 5, 1) else {
            unreachable!()
        };
        hs.network_version = network_version;
        client
            .send_message(&NetMessage::Handshake(hs), IO)
            .await
            .expect("handshake");
        let (mut rx, mut tx) = client.into_split();
        replies_until_ping_reply(&mut rx, &mut tx).await
    }

    /// Review (blocking): a Spring peer behind us got no sync notice on its first handshake,
    /// only on re-handshakes. Spring `sync_manager::recv_handshake` sends the case 2
    /// `last_irr_catch_up` notice when `msg.generation > 1 || protocol_version > base`, i.e. on
    /// the first handshake of every current Spring peer, and a Spring peer starts LIB catch-up
    /// from us only on that notice. Our handshake goes first, then exactly one notice; a peer at
    /// `proto_version_t::base` (a `network_version` at the base or outside Spring's range) gets
    /// none, and one below `block_range` gets no earliest-block id.
    #[tokio::test]
    async fn first_handshake_from_spring_peer_behind_lib_gets_last_irr_catch_up_notice() {
        let chain_id = Checksum256::from_bytes([0x64; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 100,
            lib_block_id: numbered_id(100),
            head_block_num: 110,
            head_block_id: numbered_id(110),
        });
        let cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        let handle = bind(cfg, Arc::clone(&provider)).await;
        let earliest = make_block_id(provider.earliest_available_block_num());

        let replies = first_handshake_replies(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x55; 32]),
            LIGHT_CLIENT_NETWORK_VERSION,
        )
        .await;
        let [NetMessage::Handshake(ours), NetMessage::Notice(notice)] = replies.as_slice() else {
            panic!("expected our handshake, then exactly one notice: {replies:?}");
        };
        assert_eq!(ours.generation, 1);
        assert_eq!(notice.known_trx.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_trx.pending, 100);
        assert!(notice.known_trx.ids.is_empty());
        assert_eq!(notice.known_blocks.mode, IdListMode::LastIrrCatchUp);
        assert_eq!(notice.known_blocks.pending, 110);
        assert_eq!(notice.known_blocks.ids, vec![numbered_id(110), earliest]);

        // `proto_version_t::leap_initial` (7) is above base but below `block_range` (8).
        let replies = first_handshake_replies(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x56; 32]),
            crate::p2p::NET_VERSION_BASE + 7,
        )
        .await;
        let [NetMessage::Handshake(_), NetMessage::Notice(notice)] = replies.as_slice() else {
            panic!("expected our handshake, then exactly one notice: {replies:?}");
        };
        assert_eq!(notice.known_trx.pending, 100);
        assert_eq!(notice.known_blocks.ids, vec![numbered_id(110)]);

        // `proto_version_t::base`: Spring withholds the notice from a first handshake.
        for (node_byte, network_version) in [
            (0x57, crate::p2p::NET_VERSION_BASE),
            (0x58, crate::p2p::NET_VERSION_BASE - 1),
            (
                0x59,
                crate::p2p::NET_VERSION_BASE + crate::p2p::NET_VERSION_RANGE + 1,
            ),
        ] {
            let replies = first_handshake_replies(
                handle.local_addr(),
                chain_id,
                Checksum256::from_bytes([node_byte; 32]),
                network_version,
            )
            .await;
            assert!(
                matches!(replies.as_slice(), [NetMessage::Handshake(_)]),
                "network_version {network_version:#06x}: {replies:?}"
            );
        }
        handle.shutdown();
    }

    /// Spring `to_protocol_version`: offsets above `net_version_base` up to `net_version_range`,
    /// anything else `proto_version_t::base`.
    #[test]
    fn handshake_protocol_version_matches_spring_to_protocol_version() {
        use crate::p2p::{NET_VERSION_BASE, NET_VERSION_RANGE};
        let mut hs = HandshakeMessage::new_full_node(
            Checksum256::ZERO,
            Checksum256::ZERO,
            0,
            Checksum256::ZERO,
            0,
            Checksum256::ZERO,
            1,
        );
        for (network_version, proto) in [
            (0, PROTO_VERSION_BASE),
            (NET_VERSION_BASE - 1, PROTO_VERSION_BASE),
            (NET_VERSION_BASE, PROTO_VERSION_BASE),
            (NET_VERSION_BASE + PROTO_VERSION_BLOCK_RANGE, 8),
            (LIGHT_CLIENT_NETWORK_VERSION, 11),
            (NET_VERSION_BASE + 12, 12),
            (NET_VERSION_BASE + NET_VERSION_RANGE, NET_VERSION_RANGE),
            (NET_VERSION_BASE + NET_VERSION_RANGE + 1, PROTO_VERSION_BASE),
            (u16::MAX, PROTO_VERSION_BASE),
        ] {
            hs.network_version = network_version;
            assert_eq!(hs.protocol_version(), proto, "{network_version:#06x}");
            assert_eq!(
                handshake_gets_sync_notices(&hs),
                proto > PROTO_VERSION_BASE,
                "{network_version:#06x}"
            );
        }
        hs.network_version = NET_VERSION_BASE;
        hs.generation = 2;
        assert!(handshake_gets_sync_notices(&hs));
    }

    /// Spring `recv_handshake` cases 0 to 4, on the decision alone.
    #[tokio::test]
    async fn prr048_rehandshake_reply_covers_spring_cases_two_and_four() {
        let ours = ChainHeadInfo {
            lib_block_num: 100,
            lib_block_id: numbered_id(100),
            head_block_num: 110,
            head_block_id: numbered_id(110),
        };
        let peer = |root: u32, head: u32, head_id: Checksum256| {
            HandshakeMessage::new_full_node(
                Checksum256::ZERO,
                Checksum256::from_bytes([0x54; 32]),
                root,
                Checksum256::ZERO,
                head,
                head_id,
                2,
            )
        };
        let now = Instant::now();
        let reply = async |hs: &HandshakeMessage, on_fork: bool| {
            rehandshake_reply(ours, hs, 7, 10, None, now, std::future::ready(on_fork)).await
        };
        let mode = |r: &RehandshakeReply| match r {
            RehandshakeReply::Notice(n, req) => Some((n.known_blocks.mode, req.is_some())),
            _ => None,
        };
        // Case 2 needs our LIB above the peer's head by more than min_blocks_distance (10).
        assert_eq!(
            mode(&reply(&peer(0, 89, Checksum256::ZERO), false).await),
            Some((IdListMode::LastIrrCatchUp, false))
        );
        assert_eq!(
            mode(&reply(&peer(0, 90, Checksum256::ZERO), false).await),
            Some((IdListMode::CatchUp, false))
        );
        // Case 4 with the peer's head on our branch: no request; on a fork: a request.
        assert_eq!(
            mode(&reply(&peer(100, 110, numbered_id(1110)), false).await),
            Some((IdListMode::CatchUp, false))
        );
        assert_eq!(
            mode(&reply(&peer(100, 105, Checksum256::ZERO), true).await),
            Some((IdListMode::CatchUp, true))
        );
        let RehandshakeReply::Notice(notice, _) =
            reply(&peer(0, 5, Checksum256::ZERO), false).await
        else {
            panic!("case 2 sends a notice");
        };
        assert_eq!(notice.known_blocks.ids[1], make_block_id(7));
        assert_eq!(
            notice.known_blocks.ids[1].as_bytes()[..8],
            [0, 0, 0, 7, 0, 0, 0, 0]
        );
        // Case 3 and case 0: nothing; case 1: our handshake.
        assert_eq!(
            reply(&peer(100, 111, Checksum256::ZERO), true).await,
            RehandshakeReply::Nothing
        );
        assert_eq!(
            reply(&peer(100, 110, numbered_id(110)), true).await,
            RehandshakeReply::Nothing
        );
        assert_eq!(
            reply(&peer(111, 120, Checksum256::ZERO), true).await,
            RehandshakeReply::Handshake
        );
        assert_eq!(min_blocks_distance(DEFAULT_KEEPALIVE_INTERVAL), 10);

        // A peer below `block_range` gets no earliest-block id.
        let mut old = peer(0, 5, Checksum256::ZERO);
        old.network_version = crate::p2p::NET_VERSION_BASE + 7;
        let RehandshakeReply::Notice(notice, _) = reply(&old, false).await else {
            panic!("case 2 sends a notice");
        };
        assert_eq!(notice.known_blocks.ids, vec![numbered_id(110)]);

        // A first-generation handshake at `proto_version_t::base`: no case 2 or case 4 notice,
        // but Spring still sends the case 4.1 request.
        let base_gen1 = |root: u32, head: u32| {
            let mut hs = peer(root, head, Checksum256::ZERO);
            hs.network_version = crate::p2p::NET_VERSION_BASE;
            hs.generation = 1;
            hs
        };
        assert_eq!(
            reply(&base_gen1(0, 5), true).await,
            RehandshakeReply::Nothing
        );
        assert_eq!(
            reply(&base_gen1(100, 105), false).await,
            RehandshakeReply::Nothing
        );
        let RehandshakeReply::Request(request) = reply(&base_gen1(100, 105), true).await else {
            panic!("case 4.1 sends the request alone");
        };
        assert_eq!(request.req_blocks.mode, IdListMode::CatchUp);
        // The same peer re-handshaking (generation 2) gets the notices.
        let mut base_gen2 = base_gen1(0, 5);
        base_gen2.generation = 2;
        assert!(matches!(
            reply(&base_gen2, false).await,
            RehandshakeReply::Notice(n, None) if n.known_blocks.ids.len() == 1
        ));
    }

    /// Spring `recv_handshake` case 1 and the `populate_handshake` throttle, on the decision
    /// alone.
    #[test]
    fn prr048_rehandshake_reply_rule_matches_spring() {
        let ours = ChainHeadInfo {
            lib_block_num: 100,
            lib_block_id: numbered_id(100),
            head_block_num: 110,
            head_block_id: numbered_id(110),
        };
        let peer = |root: u32, head: u32, head_id: Checksum256| {
            let mut hs = HandshakeMessage::new_full_node(
                Checksum256::ZERO,
                Checksum256::from_bytes([0x52; 32]),
                root,
                Checksum256::ZERO,
                head,
                head_id,
                2,
            );
            hs.p2p_address = "192.0.2.5:9876 - 5252525".to_owned();
            hs
        };
        let now = Instant::now();
        // Case 2 (peer head below our LIB), case 3 / 4 (around our head): no handshake.
        assert!(!rehandshake_reply_due(
            ours,
            &peer(0, 5, Checksum256::ZERO),
            None,
            now
        ));
        assert!(!rehandshake_reply_due(
            ours,
            &peer(105, 120, Checksum256::ZERO),
            None,
            now
        ));
        assert!(!rehandshake_reply_due(
            ours,
            &peer(110, 115, Checksum256::ZERO),
            None,
            now
        ));
        // Case 1: our head below the peer's LIB.
        assert!(rehandshake_reply_due(
            ours,
            &peer(111, 120, Checksum256::ZERO),
            None,
            now
        ));
        // Throttled for 50 ms after a handshake with the same head; not with a new head.
        let sent = Some((numbered_id(110), now));
        assert!(!rehandshake_reply_due(
            ours,
            &peer(111, 120, Checksum256::ZERO),
            sent,
            now
        ));
        assert!(rehandshake_reply_due(
            ours,
            &peer(111, 120, Checksum256::ZERO),
            sent,
            now + HANDSHAKE_RESEND_DELAY
        ));
        assert!(rehandshake_reply_due(
            ours,
            &peer(111, 120, Checksum256::ZERO),
            Some((numbered_id(109), now)),
            now
        ));
        // Case 0: same head.
        assert!(!rehandshake_reply_due(
            ours,
            &peer(111, 110, numbered_id(110)),
            None,
            now
        ));
    }

    /// Review (blocking): blocks and votes were broadcast to every connection, including
    /// transaction-only (`:trx`) ones, where Spring's `bcast_block` / `bcast_vote_msg` only use
    /// block connections. A `:trx` inbound peer and an outbound session to a `:trx` peer now
    /// get neither, a re-handshake that drops `:trx` starts delivery and one that adds it stops
    /// it.
    #[tokio::test]
    async fn prr048_blocks_and_votes_go_to_block_connections_only() {
        let chain_id = Checksum256::from_bytes([0x63; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 1_000_000;
        let handle = bind(cfg, provider).await;
        let registry = handle.peer_registry();
        let addr = handle.local_addr();

        let connect = |node: u8, p2p_address: &'static str| async move {
            let node_id = Checksum256::from_bytes([node; 32]);
            let mut client = P2pClient::connect_full_node_with_node_id(
                &addr.to_string(),
                node_id,
                IO,
                DEFAULT_MAX_FRAME_BYTES,
            )
            .await
            .expect("connect");
            client
                .send_message(&handshake_msg(chain_id, node_id, 0, p2p_address, 1), IO)
                .await
                .expect("handshake");
            let (mut rx, mut tx) = client.into_split();
            handshakes_until_ping_reply(&mut rx, &mut tx).await;
            (node_id, rx, tx)
        };
        let (trx_id, mut trx_rx, mut trx_tx) = connect(0x64, "192.0.2.6:9876:trx - 6464646").await;
        let (blk_id, mut blk_rx, mut blk_tx) = connect(0x65, "192.0.2.7:9876 - 6565656").await;
        // An outbound session to a peer that advertised `:trx`.
        let outbound = registry
            .try_register_outbound(Checksum256::from_bytes([0x66; 32]))
            .expect("outbound");
        let (out_cons, mut out_cons_rx) =
            PeerQueue::channel(64, DEFAULT_PEER_CONSENSUS_QUEUE_BYTES);
        let (out_tx, _out_tx_rx) = PeerQueue::channel(64, DEFAULT_PEER_TX_QUEUE_BYTES);
        let (out_control, _out_close) = InboundPeerControl::with_close_receiver();
        outbound.attach_queues(
            "192.0.2.8:9876".parse().unwrap(),
            out_cons,
            out_tx,
            PeerGossipPolicy::full(),
            out_control,
            false,
        );
        let deadline = Instant::now() + IO;
        while handle.peer_count() < 2 {
            assert!(Instant::now() < deadline, "peers not active");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let sk = antelope_finality::BlsSecretKey::from_seed(&[0x67; 32]).expect("BLS seed");
        let vote = VoteMessage {
            block_id: numbered_id(9),
            strong: true,
            finalizer_key: antelope_primitives::WireBlsPublicKey(*sk.public_key().as_bytes()),
            sig: antelope_primitives::WireBlsSignature(
                *antelope_finality::bls_sign_vote(&sk, &numbered_id(9), true)
                    .expect("sign")
                    .as_bytes(),
            ),
        };
        // Reads the peer's frames until a ping reply; the block / vote tags received meanwhile.
        async fn consensus_received(rx: &mut P2pReadHalf, tx: &mut P2pWriteHalf) -> Vec<u32> {
            let org = tx.send_time_ping(IO).await.expect("ping");
            let deadline = tokio::time::Instant::now() + IO;
            let mut got = Vec::new();
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                match rx.recv_message_with_raw(left).await {
                    Ok((NetMessage::Time(tm), _)) if tm.org == org => return got,
                    Ok((NetMessage::SignedBlock(_), _)) => got.push(7),
                    Ok((NetMessage::Vote(_), _)) => got.push(9),
                    Ok(_) => {}
                    Err(e) => panic!("connection lost: {e:?}"),
                }
            }
        }

        assert_eq!(handle.broadcast_raw_signed_block(raw_block_numbered(9)), 1);
        assert_eq!(handle.broadcast_vote(&vote), 1);
        assert_eq!(
            consensus_received(&mut blk_rx, &mut blk_tx).await,
            vec![7, 9]
        );
        assert_eq!(
            consensus_received(&mut trx_rx, &mut trx_tx).await,
            Vec::<u32>::new(),
            "a :trx inbound peer gets no blocks or votes"
        );
        assert!(
            out_cons_rx.try_recv().is_err(),
            "a :trx outbound peer neither"
        );

        // Re-handshakes: the :trx peer becomes a block connection, the other one :trx.
        trx_tx
            .send_message(
                &handshake_msg(chain_id, trx_id, 0, "192.0.2.6:9876 - 6464646", 2),
                IO,
            )
            .await
            .expect("re-handshake");
        blk_tx
            .send_message(
                &handshake_msg(chain_id, blk_id, 0, "192.0.2.7:9876:trx - 6565656", 2),
                IO,
            )
            .await
            .expect("re-handshake");
        handshakes_until_ping_reply(&mut trx_rx, &mut trx_tx).await;
        handshakes_until_ping_reply(&mut blk_rx, &mut blk_tx).await;
        // The runtime does the same for an outbound session that re-handshakes.
        registry.set_blocks_connection(outbound.token(), true);

        assert_eq!(handle.broadcast_raw_signed_block(raw_block_numbered(10)), 2);
        assert_eq!(handle.broadcast_vote(&vote), 2);
        assert_eq!(
            consensus_received(&mut trx_rx, &mut trx_tx).await,
            vec![7, 9]
        );
        assert_eq!(
            consensus_received(&mut blk_rx, &mut blk_tx).await,
            Vec::<u32>::new(),
            "a peer that switched to :trx gets no more blocks or votes"
        );
        assert!(out_cons_rx.try_recv().is_ok());
        assert!(out_cons_rx.try_recv().is_ok());
        handle.shutdown();
    }

    /// Review (non-blocking): the per-peer message rate limit also applied to the blocks we
    /// asked an inbound sync source for, so a source serving our `sync_request_message` faster
    /// than the limit (Spring has none) was sent `go_away(benign_other)` mid-sync. Blocks of the
    /// requested range are now exempt (each block number once); everything else is still
    /// limited.
    #[tokio::test]
    async fn prr048_solicited_sync_blocks_are_not_rate_limited() {
        let chain_id = Checksum256::from_bytes([0x68; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        provider.set_head_info(ChainHeadInfo {
            lib_block_num: 10,
            lib_block_id: numbered_id(10),
            head_block_num: 10,
            head_block_id: numbered_id(10),
        });
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.sync_from_inbound_peers = true;
        cfg.max_sync_batch_blocks = 30;
        cfg.max_messages_per_sec_per_peer = 5;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind server");
        let (mut rx, mut tx) = handshake_as(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x69; 32]),
            60,
        )
        .await
        .expect("peer");
        let sr = next_sync_request(&mut rx, Duration::from_secs(3))
            .await
            .expect("asked for blocks");
        assert_eq!((sr.start_block, sr.end_block), (11, 40));
        for n in 11..=40u32 {
            let frame =
                encode_raw_variant_frame(7, &raw_block_numbered(n), DEFAULT_MAX_FRAME_BYTES)
                    .expect("frame");
            tx.send_raw_frame(&frame, IO).await.expect("serve block");
        }
        for n in 11..=40u32 {
            match tokio::time::timeout(IO, events.recv()).await {
                Ok(Some(InboundP2pEvent::SignedBlock { block, .. })) => {
                    assert_eq!(block.block_num(), n);
                }
                other => panic!("block #{n} expected, got {other:?}"),
            }
        }

        // Unsolicited traffic is still limited: over the limit it is slowed down, not closed.
        // The bucket holds at most 5 tokens, so 12 pings take at least (12 - 5) / 5 s to answer.
        const PINGS: usize = 12;
        let started = tokio::time::Instant::now();
        for _ in 0..PINGS {
            tx.send_time_ping(IO)
                .await
                .expect("send ping without disconnect");
        }
        let mut pongs = 0usize;
        let deadline = tokio::time::Instant::now() + IO;
        while pongs < PINGS {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org != 0 => pongs += 1,
                Ok((NetMessage::GoAway(ga), _)) => panic!("rate limit must not close: {ga:?}"),
                Ok(_) => {}
                Err(e) => panic!("pong {pongs} of {PINGS} expected: {e:?}"),
            }
        }
        assert!(
            started.elapsed() >= Duration::from_secs(1),
            "over-limit pings were not slowed down: {:?}",
            started.elapsed()
        );
        assert!(handle.stats().inbound_rate_limit_waits >= 5);
        handle.shutdown();
    }

    /// Over the limit, a handshaked peer's transactions are dropped without being decoded or
    /// executed, and the peer stays connected: Spring has no per-peer limit, so an honest peer
    /// relaying a busy chain can exceed it, and closing it only made it redial at once (#194).
    #[tokio::test]
    async fn over_limit_transactions_are_dropped_and_the_peer_stays_connected() {
        let chain_id = Checksum256::from_bytes([0x6C; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 5;
        let (handle, mut events) = P2pServer::bind(cfg, provider).await.expect("bind server");
        let (mut rx, mut tx) = handshake_as(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x6D; 32]),
            1,
        )
        .await
        .expect("peer");

        const SENT: u8 = 30;
        for i in 0..SENT {
            let packed = antelope_primitives::PackedTransaction {
                signatures: Vec::new(),
                compression: antelope_primitives::CompressionType::None,
                packed_context_free_data: Vec::new(),
                packed_trx: vec![i; 40],
            };
            let frame = encode_raw_variant_frame(
                8,
                &packed.to_fc_bytes().unwrap(),
                DEFAULT_MAX_FRAME_BYTES,
            )
            .expect("frame");
            tx.send_raw_frame(&frame, IO)
                .await
                .expect("send transaction");
        }
        // The connection is still served after the burst.
        tx.send_time_ping(IO).await.expect("send ping");
        let deadline = tokio::time::Instant::now() + IO;
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org != 0 => break,
                Ok((NetMessage::GoAway(ga), _)) => panic!("rate limit must not close: {ga:?}"),
                Ok(_) => {}
                Err(e) => panic!("pong expected after the burst: {e:?}"),
            }
        }

        let mut delivered = 0u64;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(500), events.recv()).await
        {
            if matches!(ev, InboundP2pEvent::PackedTransaction { .. }) {
                delivered += 1;
            }
        }
        let dropped = handle.stats().inbound_trx_dropped_rate_limit;
        assert_eq!(
            delivered + dropped,
            u64::from(SENT),
            "delivered {delivered}"
        );
        assert!(dropped >= u64::from(SENT) - 10, "dropped only {dropped}");
        assert!(delivered >= 1, "a peer within its tokens is still served");
        handle.shutdown();
    }

    /// A connection that floods before completing its handshake is still closed.
    #[tokio::test]
    async fn over_limit_before_the_handshake_is_closed() {
        let chain_id = Checksum256::from_bytes([0x6E; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 5;
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind server");

        let mut raw = TcpStream::connect(handle.local_addr()).await.unwrap();
        // `time_message` (tag 3): four zero timestamps.
        let mut payload = vec![3u8];
        payload.extend_from_slice(&[0u8; 32]);
        let mut frame = u32::try_from(payload.len()).unwrap().to_le_bytes().to_vec();
        frame.extend_from_slice(&payload);
        for _ in 0..20 {
            if raw.write_all(&frame).await.is_err() {
                break;
            }
        }
        let _ = raw.flush().await;
        loop {
            let mut hdr = [0u8; 4];
            tokio::time::timeout(IO, raw.read_exact(&mut hdr))
                .await
                .expect("reply in time")
                .expect("go_away before the connection closes");
            let mut body = vec![0u8; u32::from_le_bytes(hdr) as usize];
            raw.read_exact(&mut body).await.unwrap();
            if let NetMessage::GoAway(ga) = NetMessage::decode_payload(&body).unwrap() {
                assert_eq!(ga.reason, GoAwayReason::BenignOther);
                break;
            }
        }
        handle.shutdown();
    }

    #[test]
    fn signed_block_frame_num_reads_the_previous_id() {
        let mut payload = vec![7u8];
        payload.extend(raw_block_numbered(1234));
        assert_eq!(signed_block_frame_num(&payload, 1), Some(1234));
        assert_eq!(signed_block_frame_num(&payload[..10], 1), None);
    }

    /// Setting `max_messages_per_sec_per_peer = 0` disables the inbound per-peer token bucket so
    /// busy-chain peers relaying bursts above the default 500 msg/s are not disconnected.
    #[tokio::test]
    async fn max_messages_per_sec_zero_disables_inbound_rate_limit() {
        let chain_id = Checksum256::from_bytes([0x6A; 32]);
        let provider = Arc::new(InMemoryBlockProvider::new(chain_id));
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain_id);
        cfg.max_messages_per_sec_per_peer = 0;
        let (handle, _events) = P2pServer::bind(cfg, provider).await.expect("bind server");
        let (mut rx, mut tx) = handshake_as(
            handle.local_addr(),
            chain_id,
            Checksum256::from_bytes([0x6B; 32]),
            1,
        )
        .await
        .expect("peer");

        // Send > DEFAULT_MAX_MESSAGES_PER_SEC_PER_PEER unsolicited frames in a single burst;
        // none should trigger GoAway(BenignOther) and every ping must still receive a pong.
        const BURST: usize = 700;
        let sender = tokio::spawn(async move {
            for _ in 0..BURST {
                tx.send_time_ping(IO)
                    .await
                    .expect("send ping without disconnect");
            }
            tx
        });
        let mut replies = 0usize;
        let deadline = tokio::time::Instant::now() + IO;
        while replies < BURST {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match rx.recv_message_with_raw(left).await {
                Ok((NetMessage::Time(tm), _)) if tm.org != 0 => replies += 1,
                Ok((NetMessage::GoAway(ga), _)) => {
                    panic!(
                        "rate limit disabled (=0) must not send GoAway({:?})",
                        ga.reason
                    );
                }
                Ok(_) => {}
                Err(e) => panic!("expected {BURST} time replies, got {replies} before {e:?}"),
            }
        }
        let _tx = sender.await.expect("sender task");
        handle.shutdown();
    }
}

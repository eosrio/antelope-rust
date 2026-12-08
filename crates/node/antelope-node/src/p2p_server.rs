//! Pure-Rust, zero-`unsafe` Antelope binary P2P server (`net_plugin` wire protocol).
//!
//! Speaks Spring `net_plugin` binary framing (`[u32 LE len][fc::raw net_message]`) over
//! `tokio::net::TcpListener`, enforcing:
//! - **`SB-06`** strict incoming frame size ceiling (`max_frame_bytes`, default `8 MiB`) checked
//!   before allocating any buffer,
//! - Bounded concurrent peer connections (`max_peers`),
//! - Per-peer token-bucket rate limiting (`max_messages_per_sec_per_peer`),
//! - Explicit handshake / payload read / write timeouts (`io_timeout`),
//! - Exact `chain_id`, self-connection, and duplicate `node_id` deduplication via shared
//!   [`PeerRegistry`], sending `go_away_message` (`WrongChain`, `SelfConnect`, `Duplicate`),
//! - Separate per-peer high-priority consensus/control and bounded low-priority transaction
//!   outbound queues drained with biased priority selection so transaction floods never starve
//!   or drop blocks, Savanna votes, or control replies,
//! - Configurable per-peer / listener / IP / CIDR / `node_id` transaction gossip isolation
//!   ([`PeerGossipPolicy`]) for BP-only peering,
//! - Block streaming for `sync_request_message` and `request_message` via [`BlockProvider`],
//! - Live broadcast and inbound relay of `signed_block`, `packed_transaction`, and `vote_message`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_primitives::{Checksum256, FcEncode, FcWriter, WirePublicKey, WireSignature};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

use crate::p2p::{
    DEFAULT_MAX_FRAME_BYTES, GoAwayMessage, GoAwayReason, HandshakeMessage,
    LIGHT_CLIENT_NETWORK_VERSION, NetMessage, P2pError, SignedBlock, TimeMessage, VoteMessage,
    generate_ephemeral_node_id,
};

const DEFAULT_PEER_CONSENSUS_QUEUE: usize = 256;
const DEFAULT_PEER_TX_QUEUE: usize = 256;
const DEFAULT_INBOUND_EVENT_QUEUE: usize = 1024;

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
    /// Returns the 32-byte chain identifier served by this node.
    fn chain_id(&self) -> Checksum256;

    /// Returns the node's current LIB and head block numbers and IDs.
    fn head_info(&self) -> ChainHeadInfo;

    /// Looks up raw `fc::raw`-encoded `SignedBlock` bytes by `block_num`.
    fn get_raw_block_by_num(&self, block_num: u32) -> Option<Vec<u8>>;

    /// Looks up raw `fc::raw`-encoded `SignedBlock` bytes by `block_id`.
    fn get_raw_block_by_id(&self, block_id: &Checksum256) -> Option<Vec<u8>>;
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
}

/// Configuration for [`P2pServer`].
#[derive(Debug, Clone)]
pub struct P2pServerConfig {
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
    /// Per-peer token-bucket rate limit in messages per second.
    pub max_messages_per_sec_per_peer: u32,
    /// Maximum blocks streamed per `sync_request_message`.
    pub max_sync_batch_blocks: u32,
    /// Per-peer high-priority outbound queue capacity for consensus and control frames
    /// (`SignedBlock`, Savanna `VoteMessage`, `Handshake`, `Time`, `SyncRequest` replies, `GoAway`).
    pub consensus_outbound_queue: usize,
    /// Per-peer bounded low-priority outbound queue capacity for `packed_transaction` frames.
    pub tx_outbound_queue: usize,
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
}

impl P2pServerConfig {
    /// Builds a production-default [`P2pServerConfig`] bound to `listen_addr` for `chain_id`.
    #[must_use]
    pub fn for_chain(listen_addr: SocketAddr, chain_id: Checksum256) -> Self {
        let node_id = generate_ephemeral_node_id(chain_id, &listen_addr.to_string());
        let short_id = &hex::encode(node_id.as_bytes())[..7];
        Self {
            listen_addr,
            chain_id,
            node_id,
            p2p_address: format!("{listen_addr} - {short_id}"),
            agent: "antelope-rust-node".to_owned(),
            max_peers: 64,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            io_timeout: Duration::from_secs(10),
            max_messages_per_sec_per_peer: 500,
            max_sync_batch_blocks: 500,
            consensus_outbound_queue: DEFAULT_PEER_CONSENSUS_QUEUE,
            tx_outbound_queue: DEFAULT_PEER_TX_QUEUE,
            suppress_tx_gossip: false,
            tx_isolated_peers: Vec::new(),
            tx_isolated_cidrs: Vec::new(),
            tx_isolated_node_ids: Vec::new(),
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
#[derive(Debug, Clone)]
pub enum InboundP2pEvent {
    /// Full signed block received from a peer (variant `7`).
    SignedBlock {
        /// Remote peer socket address.
        peer_addr: SocketAddr,
        /// Exact raw `fc::raw`-encoded `SignedBlock` bytes.
        raw_signed_block: Vec<u8>,
        /// Decoded header, receipts, and block extensions.
        block: Box<SignedBlock>,
    },
    /// Raw `fc::raw`-encoded `packed_transaction` payload received from a peer (variant `8`).
    PackedTransaction {
        /// Remote peer socket address.
        peer_addr: SocketAddr,
        /// Raw `packed_transaction` bytes (after the variant `8` discriminant).
        raw_payload: Vec<u8>,
    },
    /// Savanna finalizer `vote_message` received from a peer (variant `9`).
    Vote {
        /// Remote peer socket address.
        peer_addr: SocketAddr,
        /// Decoded Savanna BLS12-381 vote message.
        vote: Box<VoteMessage>,
    },
}

/// Runtime hardening counters exposed by [`PeerRegistry`] and [`P2pServerHandle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct P2pServerStats {
    /// Total duplicate `node_id` registrations rejected (inbound `GoAway(Duplicate)` + outbound dedup).
    pub duplicate_rejections: u64,
    /// Total low-priority `packed_transaction` broadcast frames dropped due to saturated tx queues.
    pub tx_frames_dropped: u64,
    /// Total high-priority consensus broadcast frames dropped due to saturated consensus queues.
    pub consensus_frames_dropped: u64,
    /// Total `packed_transaction` broadcast deliveries suppressed by peer [`PeerGossipPolicy`].
    pub tx_suppressed_skips: u64,
}

struct PeerEntry {
    peer_addr: SocketAddr,
    node_id: Checksum256,
    consensus_tx: mpsc::Sender<Vec<u8>>,
    tx_out_tx: mpsc::Sender<Vec<u8>>,
    policy: PeerGossipPolicy,
}

#[derive(Default)]
struct PeerRegistryState {
    peers: HashMap<u64, PeerEntry>,
    active_node_ids: HashMap<Checksum256, u64>,
    id_to_node_id: HashMap<u64, Checksum256>,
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
}

impl Drop for OutboundPeerGuard {
    fn drop(&mut self) {
        self.registry.unregister_outbound_node_id(self.token);
    }
}

/// Shared active-peer registry tracking connected peer `node_id`s across inbound [`P2pServer`]
/// connections and outbound P2P client sessions (`GossipHub` integration) to prevent duplicate
/// connections and dispatch priority-separated broadcasts.
pub struct PeerRegistry {
    next_id: AtomicU64,
    active_count: AtomicUsize,
    duplicate_rejections: AtomicU64,
    tx_frames_dropped: AtomicU64,
    consensus_frames_dropped: AtomicU64,
    tx_suppressed_skips: AtomicU64,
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
    /// Creates an empty shared [`PeerRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            active_count: AtomicUsize::new(0),
            duplicate_rejections: AtomicU64::new(0),
            tx_frames_dropped: AtomicU64::new(0),
            consensus_frames_dropped: AtomicU64::new(0),
            tx_suppressed_skips: AtomicU64::new(0),
            state: RwLock::new(PeerRegistryState::default()),
        }
    }

    fn reserve_inbound_node(&self, node_id: Checksum256) -> Option<u64> {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active_node_ids.contains_key(&node_id) {
            self.duplicate_rejections.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        state.active_node_ids.insert(node_id, id);
        state.id_to_node_id.insert(id, node_id);
        Some(id)
    }

    fn activate_inbound_peer(
        &self,
        id: u64,
        peer_addr: SocketAddr,
        node_id: Checksum256,
        consensus_tx: mpsc::Sender<Vec<u8>>,
        tx_out_tx: mpsc::Sender<Vec<u8>>,
        policy: PeerGossipPolicy,
    ) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.peers.insert(
            id,
            PeerEntry {
                peer_addr,
                node_id,
                consensus_tx,
                tx_out_tx,
                policy,
            },
        );
        self.active_count
            .store(state.peers.len(), Ordering::Release);
    }

    fn rebind_inbound_node(
        &self,
        id: u64,
        new_node_id: Checksum256,
        new_policy: PeerGossipPolicy,
    ) -> bool {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&owner) = state.active_node_ids.get(&new_node_id) {
            if owner == id {
                if let Some(entry) = state.peers.get_mut(&id) {
                    entry.policy = new_policy;
                }
                return true;
            }
            self.duplicate_rejections.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if let Some(old_node_id) = state.id_to_node_id.insert(id, new_node_id)
            && state.active_node_ids.get(&old_node_id) == Some(&id)
        {
            state.active_node_ids.remove(&old_node_id);
        }
        state.active_node_ids.insert(new_node_id, id);
        if let Some(entry) = state.peers.get_mut(&id) {
            entry.node_id = new_node_id;
            entry.policy = new_policy;
        }
        true
    }

    fn tighten_inbound_tx_suppression(&self, id: u64) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = state.peers.get_mut(&id) {
            entry.policy.suppress_tx_gossip = true;
        }
    }

    fn unregister(&self, id: u64) {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.peers.remove(&id);
        if let Some(node_id) = state.id_to_node_id.remove(&id)
            && state.active_node_ids.get(&node_id) == Some(&id)
        {
            state.active_node_ids.remove(&node_id);
        }
        self.active_count
            .store(state.peers.len(), Ordering::Release);
    }

    /// Atomically registers an outbound peer's `node_id` in the shared registry, returning an
    /// RAII [`OutboundPeerGuard`] that unregisters the `node_id` on drop, or `None` if an active
    /// inbound or outbound connection already holds `node_id`.
    #[must_use]
    pub fn try_register_outbound(
        self: &Arc<Self>,
        node_id: Checksum256,
    ) -> Option<OutboundPeerGuard> {
        let token = self.register_outbound_node_id(node_id)?;
        Some(OutboundPeerGuard {
            registry: Arc::clone(self),
            token,
            node_id,
        })
    }

    /// Atomically registers an outbound peer `node_id`, returning an opaque lease token or `None`
    /// if `node_id` is already registered by another active connection.
    #[must_use]
    pub fn register_outbound_node_id(&self, node_id: Checksum256) -> Option<u64> {
        self.reserve_inbound_node(node_id)
    }

    /// Releases an outbound peer `node_id` lease token previously acquired via
    /// [`PeerRegistry::register_outbound_node_id`].
    pub fn unregister_outbound_node_id(&self, token: u64) {
        self.unregister(token);
    }

    /// Returns `true` if `node_id` is currently registered by any active inbound or outbound peer.
    #[must_use]
    pub fn contains_node_id(&self, node_id: &Checksum256) -> bool {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_node_ids.contains_key(node_id)
    }

    /// Returns a snapshot of all currently active peer `node_id`s (inbound and outbound).
    #[must_use]
    pub fn active_node_ids(&self) -> Vec<Checksum256> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_node_ids.keys().copied().collect()
    }

    /// Returns the total number of registered active peer `node_id`s (inbound + outbound).
    #[must_use]
    pub fn active_node_count(&self) -> usize {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active_node_ids.len()
    }

    /// Returns the number of active handshaked inbound server peers.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Updates the [`PeerGossipPolicy`] for an active inbound peer identified by `node_id`.
    /// Returns `true` if the peer was found and updated.
    pub fn set_peer_gossip_policy(&self, node_id: &Checksum256, policy: PeerGossipPolicy) -> bool {
        let mut state = self
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(&id) = state.active_node_ids.get(node_id) else {
            return false;
        };
        let Some(entry) = state.peers.get_mut(&id) else {
            return false;
        };
        entry.policy = policy;
        true
    }

    /// Returns the active [`PeerGossipPolicy`] for an inbound peer identified by `node_id`.
    #[must_use]
    pub fn peer_gossip_policy(&self, node_id: &Checksum256) -> Option<PeerGossipPolicy> {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let &id = state.active_node_ids.get(node_id)?;
        state.peers.get(&id).map(|entry| entry.policy)
    }

    /// Returns a snapshot of the registry's P2P hardening counters.
    #[must_use]
    pub fn stats(&self) -> P2pServerStats {
        P2pServerStats {
            duplicate_rejections: self.duplicate_rejections.load(Ordering::Relaxed),
            tx_frames_dropped: self.tx_frames_dropped.load(Ordering::Relaxed),
            consensus_frames_dropped: self.consensus_frames_dropped.load(Ordering::Relaxed),
            tx_suppressed_skips: self.tx_suppressed_skips.load(Ordering::Relaxed),
        }
    }

    fn broadcast_consensus_frame_except(
        &self,
        frame: Vec<u8>,
        exclude_peer: Option<SocketAddr>,
    ) -> usize {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut sent = 0usize;
        for entry in state.peers.values() {
            if exclude_peer == Some(entry.peer_addr) {
                continue;
            }
            match entry.consensus_tx.try_send(frame.clone()) {
                Ok(()) => sent += 1,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.consensus_frames_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        sent
    }

    fn broadcast_tx_frame_except(&self, frame: Vec<u8>, exclude_peer: Option<SocketAddr>) -> usize {
        let state = self
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut sent = 0usize;
        for entry in state.peers.values() {
            if exclude_peer == Some(entry.peer_addr) {
                continue;
            }
            if entry.policy.suppress_tx_gossip {
                self.tx_suppressed_skips.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            match entry.tx_out_tx.try_send(frame.clone()) {
                Ok(()) => sent += 1,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.tx_frames_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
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

    fn allow(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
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

    /// Broadcasts a raw `fc::raw`-encoded `SignedBlock` (variant `7`) to all handshaked peers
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
            .broadcast_consensus_frame_except(frame, exclude_peer)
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
        self.registry.broadcast_tx_frame_except(frame, exclude_peer)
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
            .broadcast_consensus_frame_except(frame, exclude_peer)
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
        config: P2pServerConfig,
        provider: Arc<dyn BlockProvider>,
        registry: Arc<PeerRegistry>,
    ) -> Result<(P2pServerHandle, mpsc::Receiver<InboundP2pEvent>), P2pError> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let max_frame_bytes = config.max_frame_bytes;

        let peer_slots = Arc::new(Semaphore::new(config.max_peers.max(1)));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (event_tx, event_rx) = mpsc::channel(DEFAULT_INBOUND_EVENT_QUEUE);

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
                        let Ok(permit) = Arc::clone(&peer_slots).try_acquire_owned() else {
                            // Peer cap reached: drop gracefully without crashing listener.
                            drop(stream);
                            continue;
                        };
                        let cfg = Arc::clone(&config);
                        let prov = Arc::clone(&provider);
                        let reg = Arc::clone(&registry_clone);
                        let ev_tx = event_tx.clone();
                        let peer_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_peer_connection(
                                stream,
                                peer_addr,
                                cfg,
                                prov,
                                reg,
                                ev_tx,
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

async fn read_frame_payload(
    reader: &mut tokio::net::tcp::OwnedReadHalf,
    max_frame_bytes: usize,
    header_timeout: Option<Duration>,
    body_timeout: Duration,
) -> Result<Vec<u8>, P2pError> {
    let mut hdr = [0u8; 4];
    match header_timeout {
        Some(t) => match tokio::time::timeout(t, reader.read_exact(&mut hdr)).await {
            Ok(Ok(_)) => {}
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(P2pError::Closed);
            }
            Ok(Err(e)) => return Err(P2pError::Io(e)),
            Err(_) => return Err(P2pError::Timeout(t)),
        },
        None => match reader.read_exact(&mut hdr).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(P2pError::Closed);
            }
            Err(e) => return Err(P2pError::Io(e)),
        },
    }

    // SB-06 mandatory check strictly BEFORE allocating the frame payload buffer!
    let len = u32::from_le_bytes(hdr) as usize;
    if len == 0 || len > max_frame_bytes {
        return Err(P2pError::FrameTooLarge {
            len,
            max: max_frame_bytes,
        });
    }

    let mut payload = vec![0u8; len];
    match tokio::time::timeout(body_timeout, reader.read_exact(&mut payload)).await {
        Ok(Ok(_)) => Ok(payload),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(P2pError::Closed),
        Ok(Err(e)) => Err(P2pError::Io(e)),
        Err(_) => Err(P2pError::Timeout(body_timeout)),
    }
}

async fn send_go_away_best_effort(
    consensus_tx: &mpsc::Sender<Vec<u8>>,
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

async fn handle_peer_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<P2pServerConfig>,
    provider: Arc<dyn BlockProvider>,
    registry: Arc<PeerRegistry>,
    event_tx: mpsc::Sender<InboundP2pEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.into_split();
    let consensus_cap = config.consensus_outbound_queue.max(1);
    let tx_cap = config.tx_outbound_queue.max(1);
    let (consensus_tx, mut consensus_rx) = mpsc::channel::<Vec<u8>>(consensus_cap);
    let (tx_out_tx, mut tx_out_rx) = mpsc::channel::<Vec<u8>>(tx_cap);
    let mut pending_tx_out = Some(tx_out_tx);

    let write_timeout = config.io_timeout;
    // Biased priority drain: consensus & control frames (`SignedBlock`, Savanna `VoteMessage`,
    // `Handshake`, `Time`, `SyncRequest` replies, `GoAway`) ALWAYS preempt buffered
    // `packed_transaction` frames. Once `consensus_rx` closes (connection shutting down after
    // draining any final `GoAway`), exit immediately without flushing stale low-priority txs.
    let writer_task = tokio::spawn(async move {
        let mut tx_open = true;
        loop {
            let frame = tokio::select! {
                biased;
                maybe_consensus = consensus_rx.recv() => {
                    match maybe_consensus {
                        Some(frame) => frame,
                        None => break,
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
            };

            if write_frame_timed(&mut writer, &frame, write_timeout)
                .await
                .is_err()
            {
                break;
            }
        }
    });

    let mut bucket = TokenBucket::new(config.max_messages_per_sec_per_peer);
    let mut peer_id: Option<u64> = None;
    let mut peer_node_id: Option<Checksum256> = None;
    let mut handshake_gen: i16 = 0;

    loop {
        let header_timeout = if peer_id.is_none() {
            Some(config.io_timeout)
        } else {
            None
        };

        let payload = tokio::select! {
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
            res = read_frame_payload(&mut reader, config.max_frame_bytes, header_timeout, config.io_timeout) => {
                match res {
                    Ok(p) => p,
                    Err(P2pError::FrameTooLarge { .. }) => {
                        send_go_away_best_effort(&consensus_tx, GoAwayReason::FatalOther, config.node_id, config.max_frame_bytes, config.io_timeout).await;
                        break;
                    }
                    Err(_) => break,
                }
            }
        };

        if !bucket.allow() {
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

        let msg = match NetMessage::decode_payload(&payload) {
            Ok(m) => m,
            Err(_) => {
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

                if let Some(id) = peer_id {
                    if peer_node_id != Some(hs.node_id) {
                        let new_policy = config.resolve_peer_gossip_policy(
                            peer_addr,
                            hs.node_id,
                            &hs.p2p_address,
                        );
                        if !registry.rebind_inbound_node(id, hs.node_id, new_policy) {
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
                        registry.tighten_inbound_tx_suppression(id);
                    }
                    handshake_gen = handshake_gen.saturating_add(1);
                    let reply = build_server_handshake(&config, provider.as_ref(), handshake_gen);
                    if let Some(frame) = encode_net_message_frame(
                        &NetMessage::Handshake(Box::new(reply)),
                        config.max_frame_bytes,
                    ) && consensus_tx.send(frame).await.is_err()
                    {
                        break;
                    }
                } else {
                    // Atomically reserve `hs.node_id` BEFORE replying with our `Handshake` so
                    // duplicate peers strictly receive `GoAway(Duplicate)` with zero TOCTOU race.
                    let Some(id) = registry.reserve_inbound_node(hs.node_id) else {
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
                    if let Some(frame) = encode_net_message_frame(
                        &NetMessage::Handshake(Box::new(reply)),
                        config.max_frame_bytes,
                    ) && consensus_tx.send(frame).await.is_err()
                    {
                        break;
                    }

                    let policy =
                        config.resolve_peer_gossip_policy(peer_addr, hs.node_id, &hs.p2p_address);
                    if let Some(tx_sender) = pending_tx_out.take() {
                        registry.activate_inbound_peer(
                            id,
                            peer_addr,
                            hs.node_id,
                            consensus_tx.clone(),
                            tx_sender,
                            policy,
                        );
                    }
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
                }
            }
            _ if peer_id.is_none() => {
                // Reject non-control messages prior to a valid handshake.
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
            NetMessage::SyncRequest(sr) => {
                if sr.start_block == 0
                    || sr.end_block == 0
                    || sr.end_block < sr.start_block
                    || config.max_sync_batch_blocks == 0
                {
                    continue;
                }
                let max_end = sr
                    .start_block
                    .saturating_add(config.max_sync_batch_blocks.saturating_sub(1));
                let target_end = sr.end_block.min(max_end);
                for bn in sr.start_block..=target_end {
                    let Some(raw_block) = provider.get_raw_block_by_num(bn) else {
                        break;
                    };
                    let Some(frame) =
                        encode_raw_variant_frame(7, &raw_block, config.max_frame_bytes)
                    else {
                        break;
                    };
                    if consensus_tx.send(frame).await.is_err() {
                        break;
                    }
                }
            }
            NetMessage::Request(req) => {
                let max_req = config.max_sync_batch_blocks.max(1) as usize;
                for id in req.req_blocks.ids.into_iter().take(max_req) {
                    if let Some(raw_block) = provider.get_raw_block_by_id(&id) {
                        if let Some(frame) =
                            encode_raw_variant_frame(7, &raw_block, config.max_frame_bytes)
                            && consensus_tx.send(frame).await.is_err()
                        {
                            break;
                        }
                    } else if let Some(frame) = encode_net_message_frame(
                        &NetMessage::BlockNack { id },
                        config.max_frame_bytes,
                    ) && consensus_tx.send(frame).await.is_err()
                    {
                        break;
                    }
                }
            }
            NetMessage::SignedBlock(block) => {
                // Strip leading 1-byte variant tag `7` to preserve exact `SignedBlock` bytes.
                // Forward strictly to the node runtime for consensus/signature validation before
                // any outbound peer relay (never blindly amplify unvalidated blocks).
                let raw_signed_block = payload.get(1..).unwrap_or_default().to_vec();
                let _ = event_tx.try_send(InboundP2pEvent::SignedBlock {
                    peer_addr,
                    raw_signed_block,
                    block,
                });
            }
            NetMessage::PackedTransaction { .. } => {
                // Forward strictly to the node runtime for signature/auth/TaPoS validation before
                // any outbound peer relay.
                let raw_payload = payload.get(1..).unwrap_or_default().to_vec();
                let _ = event_tx.try_send(InboundP2pEvent::PackedTransaction {
                    peer_addr,
                    raw_payload,
                });
            }
            NetMessage::Vote(vote) => {
                // Forward strictly to the node runtime for BLS12-381 vote verification before
                // any outbound peer relay.
                let _ = event_tx.try_send(InboundP2pEvent::Vote { peer_addr, vote });
            }
            NetMessage::Notice(_)
            | NetMessage::ChainSize(_)
            | NetMessage::BlockNack { .. }
            | NetMessage::BlockNotice { .. }
            | NetMessage::GossipBpPeers { .. }
            | NetMessage::TransactionNotice { .. } => {}
        }
    }

    if let Some(id) = peer_id {
        registry.unregister(id);
    }
    drop(pending_tx_out);
    drop(consensus_tx);
    let _ = writer_task.await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::P2pClient;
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
        let m1 = client.recv_message(Duration::from_secs(2)).await.unwrap();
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
            0,
            Checksum256::ZERO,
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
            fork_db_head_num: 0,
            fork_db_head_id: Checksum256::ZERO,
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
        let m1 = c1.recv_message(Duration::from_secs(2)).await.unwrap();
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
        for _ in 0..2 {
            match read_msg(&mut c2_raw).await {
                NetMessage::PackedTransaction { .. } => saw_tx = true,
                NetMessage::SignedBlock(b) if b.block_num() == bn200 => saw_blk = true,
                other => panic!("unexpected frame on full peer c2: {other:?}"),
            }
        }
        assert!(
            saw_tx && saw_blk,
            "full peer c2 must receive both tx and block"
        );

        // c2 sends a signed block inbound -> emitted on `events` receiver AND NOT blindly
        // re-broadcast to c1 prior to runtime consensus/signature validation!
        let inbound_frame = encode_raw_variant_frame(7, &raw200, DEFAULT_MAX_FRAME_BYTES).unwrap();
        c2_raw.write_all(&inbound_frame).await.unwrap();
        let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("inbound event timeout")
            .expect("inbound event");
        assert!(matches!(
            ev,
            InboundP2pEvent::SignedBlock { block, .. } if block.block_num() == bn200
        ));
        assert!(
            matches!(
                c1.recv_message(Duration::from_millis(120)).await,
                Err(P2pError::Timeout(_))
            ),
            "unvalidated inbound block must NOT be blindly amplified to other peers"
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
}

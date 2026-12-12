//! Savanna vote verification off the chain writer (PRR-046).
//!
//! Spring checks peer `vote_message`s in a dedicated thread pool (`vote_processor_t`,
//! `vote_processor.hpp`), never on the main controller thread:
//!
//! - votes for blocks at or below LIB are dropped before any work;
//! - each connection may have at most `max_votes_per_connection` (2500) votes queued or waiting
//!   for their block; one more closes the connection (`max_exceeded`);
//! - votes whose block is not known yet are kept for later, and dropped after five seconds;
//! - a vote with a finalizer key outside the block's policies (`unknown_public_key`) or with a
//!   bad signature (`invalid_signature`) closes the connection (`net_plugin` `on_voted` ->
//!   `connection::close(false)`, without a `go_away_message`).
//!
//! Before PRR-046 every peer vote went through the serial inbound pump straight to the chain
//! writer, which ran its BLS12-381 pairing on the writer thread, never penalized a bad vote, and
//! kept early votes in a 256-block buffer that anyone could flush with votes for random ids.
//!
//! [`VoteProcessor`] runs those checks on its own bounded worker threads. The chain writer
//! publishes every block it can aggregate votes for (the Savanna fork tree nodes) to a
//! [`VoteTargetRegistry`]; a worker verifies a vote against that target (finalizer key lookup,
//! duplicate check, one pairing), relays a newly verified vote at once, and hands it to the
//! writer for aggregation. Invalid votes never reach the writer. Early votes are counted per
//! connection, and when the shared early-vote buffer is full the connection holding the most
//! buffered votes loses its oldest one, so one peer cannot evict the others' votes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};
use std::time::{Duration, Instant};

use antelope_crypto::bls::{PreparedBlsMessage, bls_verify_prepared_message};
use antelope_crypto::{BlsPublicKey, BlsSignature, savanna_weak_digest};
use antelope_finality::FinalizerPolicy;
use antelope_primitives::{BlockHeader, Checksum256};
use tokio::sync::mpsc as tokio_mpsc;

use crate::p2p::{GoAwayReason, VoteMessage};
use crate::p2p_server::{InboundCharge, InboundPeerControl, PeerRegistry};

/// Votes one connection may have queued for verification or waiting for their block, as Spring
/// `vote_processor_t::max_votes_per_connection`. One more closes the connection.
pub(crate) const MAX_VOTES_PER_CONNECTION: u32 = 2_500;

/// A vote whose block has not arrived after this long is dropped, as Spring
/// `vote_processor_t::too_old`.
pub(crate) const EARLY_VOTE_TOO_OLD: Duration = Duration::from_secs(5);

/// Votes for blocks more than this many blocks above our head are dropped without any work or
/// penalty: their block cannot arrive before the vote expires, and keeping them would let a peer
/// park votes for arbitrary far-future ids.
pub(crate) const MAX_VOTE_BLOCKS_AHEAD_OF_HEAD: u32 = 1_024;

/// Early votes buffered across all connections. With [`MAX_VOTES_PER_CONNECTION`] per
/// connection, several connections are needed to fill it, and then the connection holding the
/// most buffered votes loses its oldest one first.
pub(crate) const MAX_EARLY_VOTES: usize = 16_384;

/// Default number of vote verification threads (Spring `config::default_vote_thread_pool_size`).
pub(crate) const DEFAULT_VOTE_THREADS: usize = crate::config::DEFAULT_VOTE_THREADS as usize;

/// Tunables of a [`VoteProcessor`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct VoteProcessorConfig {
    /// Verification threads (Spring `vote-threads`). `0` disables vote processing: peer votes
    /// are dropped on arrival and never relayed, as Spring does with `vote-threads = 0`.
    pub(crate) threads: usize,
    pub(crate) max_votes_per_connection: u32,
    pub(crate) too_old: Duration,
    pub(crate) max_blocks_ahead: u32,
    pub(crate) max_early_votes: usize,
}

impl Default for VoteProcessorConfig {
    fn default() -> Self {
        Self {
            threads: DEFAULT_VOTE_THREADS,
            max_votes_per_connection: MAX_VOTES_PER_CONNECTION,
            too_old: EARLY_VOTE_TOO_OLD,
            max_blocks_ahead: MAX_VOTE_BLOCKS_AHEAD_OF_HEAD,
            max_early_votes: MAX_EARLY_VOTES,
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// ============================================================================
// Vote targets published by the chain writer
// ============================================================================

/// What a vote on one block is checked against: the block's finality digest and the finalizer
/// policies its `AggregatingQc` aggregates for (Spring `block_state::aggregate_vote`).
pub(crate) struct VoteTarget {
    block_num: u32,
    strong_digest: Checksum256,
    active: Arc<FinalizerPolicy>,
    pending: Option<Arc<FinalizerPolicy>>,
    /// Finalizers whose vote on this block was already verified (by a worker or by the writer).
    voted: Mutex<HashSet<BlsPublicKey>>,
}

/// Result of checking one vote against its [`VoteTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetVerdict {
    /// First valid vote of this finalizer on this block.
    Accepted,
    /// This finalizer's vote on this block was already verified; no pairing was run.
    Duplicate,
    /// The key is in neither the active nor the pending policy (Spring `unknown_public_key`).
    UnknownFinalizer,
    /// The signature does not verify (Spring `invalid_signature`).
    InvalidSignature,
}

impl VoteTarget {
    pub(crate) fn new(
        block_num: u32,
        strong_digest: Checksum256,
        active: Arc<FinalizerPolicy>,
        pending: Option<Arc<FinalizerPolicy>>,
    ) -> Self {
        Self {
            block_num,
            strong_digest,
            active,
            pending,
            voted: Mutex::new(HashSet::new()),
        }
    }

    pub(crate) const fn block_num(&self) -> u32 {
        self.block_num
    }

    #[cfg(test)]
    pub(crate) fn active_policy(&self) -> &FinalizerPolicy {
        &self.active
    }

    fn has_finalizer(&self, key: &BlsPublicKey) -> bool {
        let in_policy = |p: &FinalizerPolicy| p.finalizers.iter().any(|f| f.public_key == *key);
        in_policy(&self.active) || self.pending.as_deref().is_some_and(in_policy)
    }

    /// Records that `key`'s vote on this block is verified (for example the node's own vote).
    pub(crate) fn mark_voted(&self, key: BlsPublicKey) {
        lock(&self.voted).insert(key);
    }

    /// Forgets that `key`'s vote on this block was verified: the verified copy never reached the
    /// chain writer's aggregation, so the next copy must be verified again (PRR-046).
    fn unmark_voted(&self, key: &BlsPublicKey) {
        lock(&self.voted).remove(key);
    }

    /// Same checks, in the same order, as `AggregatingQc::ingest_vote` (key lookup, duplicate,
    /// then one pairing against the strong or weak finality digest), without aggregating.
    pub(crate) fn verify(&self, vote: &VoteMessage, prepared: &PreparedCache) -> TargetVerdict {
        let key = BlsPublicKey::from(vote.finalizer_key);
        if !self.has_finalizer(&key) {
            return TargetVerdict::UnknownFinalizer;
        }
        if lock(&self.voted).contains(&key) {
            return TargetVerdict::Duplicate;
        }
        let msg = prepared.get(&self.strong_digest, vote.strong);
        match bls_verify_prepared_message(&key, &msg, &BlsSignature::from(vote.sig)) {
            Ok(true) => {
                if lock(&self.voted).insert(key) {
                    TargetVerdict::Accepted
                } else {
                    TargetVerdict::Duplicate
                }
            }
            Ok(false) | Err(_) => TargetVerdict::InvalidSignature,
        }
    }
}

/// Prepared (hashed to G2, Miller-loop ready) finality digests of the most recent vote targets.
/// Votes arrive for the last few blocks, so a handful of entries avoids repeating `hash_to_g2`
/// for every vote without keeping a prepared message for every reversible block.
pub(crate) struct PreparedCache {
    entries: Mutex<std::collections::VecDeque<PreparedEntry>>,
}

const PREPARED_CACHE_ENTRIES: usize = 32;

/// `((strong digest, strong?), prepared message)`.
type PreparedEntry = ((Checksum256, bool), Arc<PreparedBlsMessage>);

impl Default for PreparedCache {
    fn default() -> Self {
        Self {
            entries: Mutex::new(std::collections::VecDeque::with_capacity(
                PREPARED_CACHE_ENTRIES,
            )),
        }
    }
}

impl PreparedCache {
    fn get(&self, strong_digest: &Checksum256, strong: bool) -> Arc<PreparedBlsMessage> {
        let key = (*strong_digest, strong);
        if let Some((_, m)) = lock(&self.entries).iter().find(|(k, _)| *k == key) {
            return Arc::clone(m);
        }
        // Prepared outside the lock: two threads may both prepare the same digest once.
        let msg = Arc::new(if strong {
            PreparedBlsMessage::new(strong_digest.as_bytes())
        } else {
            PreparedBlsMessage::new(&savanna_weak_digest(strong_digest))
        });
        let mut entries = lock(&self.entries);
        if !entries.iter().any(|(k, _)| *k == key) {
            if entries.len() >= PREPARED_CACHE_ENTRIES {
                entries.pop_front();
            }
            entries.push_back((key, Arc::clone(&msg)));
        }
        msg
    }
}

type TargetListener = Box<dyn Fn(&Checksum256) + Send + Sync>;

/// Blocks votes can be aggregated for, published by the chain writer's Savanna fork tree (the
/// thread-safe equivalent of Spring's `fetch_block_func` lookup into the fork database).
#[derive(Default)]
pub(crate) struct VoteTargetRegistry {
    targets: RwLock<HashMap<Checksum256, Arc<VoteTarget>>>,
    listener: RwLock<Option<TargetListener>>,
    /// Policies of recently published targets, shared instead of copied for each block.
    recent_policies: Mutex<Vec<Arc<FinalizerPolicy>>>,
}

impl std::fmt::Debug for VoteTargetRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoteTargetRegistry")
            .field("targets", &self.len())
            .finish()
    }
}

impl VoteTargetRegistry {
    /// Publishes `block_id`. A block already published keeps its target (and the finalizers
    /// already verified on it). Votes buffered for the block are then queued for verification.
    pub(crate) fn publish(
        &self,
        block_id: Checksum256,
        make: impl FnOnce() -> VoteTarget,
    ) -> Option<Arc<VoteTarget>> {
        let target = {
            let mut targets = self
                .targets
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if targets.contains_key(&block_id) {
                return None;
            }
            let target = Arc::new(make());
            targets.insert(block_id, Arc::clone(&target));
            target
        };
        if let Some(listener) = self
            .listener
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            listener(&block_id);
        }
        Some(target)
    }

    /// Returns a shared `Arc` of `policy`, reusing the one of a recently published target when
    /// it is the same policy, so publishing a block does not copy the policy each time.
    pub(crate) fn share_policy(&self, policy: &FinalizerPolicy) -> Arc<FinalizerPolicy> {
        let mut recent = lock(&self.recent_policies);
        if let Some(p) = recent
            .iter()
            .find(|p| p.generation == policy.generation && ***p == *policy)
        {
            return Arc::clone(p);
        }
        let shared = Arc::new(policy.clone());
        if recent.len() >= 4 {
            recent.remove(0);
        }
        recent.push(Arc::clone(&shared));
        shared
    }

    pub(crate) fn get(&self, block_id: &Checksum256) -> Option<Arc<VoteTarget>> {
        self.targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(block_id)
            .cloned()
    }

    /// `true` while `block_id` is a node of the Savanna fork tree (every node is published and
    /// removed again when the tree drops it), side branches included (PRR-047).
    pub(crate) fn contains(&self, block_id: &Checksum256) -> bool {
        self.targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(block_id)
    }

    pub(crate) fn remove(&self, block_id: &Checksum256) {
        self.targets
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(block_id);
    }

    pub(crate) fn mark_voted(&self, block_id: &Checksum256, key: BlsPublicKey) {
        if let Some(t) = self.get(block_id) {
            t.mark_voted(key);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.targets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn set_listener(&self, listener: TargetListener) {
        *self
            .listener
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(listener);
    }
}

// ============================================================================
// Peers
// ============================================================================

/// One connection votes arrive on: its identity for per-connection accounting (the id of its
/// close handle), its close handle, and what to exclude when relaying its votes.
#[derive(Clone, Debug)]
pub(crate) struct VotePeer {
    control: InboundPeerControl,
    exclude_inbound: Option<SocketAddr>,
    exclude_outbound: Option<u64>,
    outbound_label: Option<Arc<str>>,
}

impl VotePeer {
    /// An inbound connection of the P2P listener.
    pub(crate) const fn inbound(peer_addr: SocketAddr, control: InboundPeerControl) -> Self {
        Self {
            control,
            exclude_inbound: Some(peer_addr),
            exclude_outbound: None,
            outbound_label: None,
        }
    }

    /// An outbound session; `outbound_id` is its gossip subscription id.
    pub(crate) fn outbound(peer_addr: &str, outbound_id: u64, control: InboundPeerControl) -> Self {
        Self {
            control,
            exclude_inbound: None,
            exclude_outbound: Some(outbound_id),
            outbound_label: Some(Arc::from(peer_addr)),
        }
    }

    fn id(&self) -> u64 {
        self.control.id()
    }

    pub(crate) const fn exclude_inbound(&self) -> Option<SocketAddr> {
        self.exclude_inbound
    }

    pub(crate) const fn exclude_outbound(&self) -> Option<u64> {
        self.exclude_outbound
    }
}

impl std::fmt::Display for VotePeer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.exclude_inbound, &self.outbound_label) {
            (Some(addr), _) => write!(f, "inbound peer {addr}"),
            (None, Some(label)) => write!(f, "outbound peer {label}"),
            (None, None) => f.write_str("peer"),
        }
    }
}

// ============================================================================
// Processor
// ============================================================================

/// What [`VoteProcessor::submit`] did with a vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VoteSubmit {
    /// Queued for verification.
    Queued,
    /// Vote processing is disabled (`vote-threads = 0`): dropped without penalty.
    Disabled,
    /// At or below LIB: dropped without verification or penalty.
    BelowLib,
    /// Too far above our head: dropped without verification or penalty.
    TooFarAhead,
    /// The connection is closing: dropped.
    PeerClosing,
    /// The connection exceeded [`MAX_VOTES_PER_CONNECTION`] and is being closed.
    MaxExceeded,
    /// The processor stopped.
    Stopped,
}

/// A vote a worker verified, on its way to the chain writer for aggregation (PRR-046).
///
/// Its finalizer is marked as voted on the block's [`VoteTarget`] at once, so concurrent copies
/// relayed by other peers cost no second pairing. The mark only stands once the writer has the
/// vote: call [`Self::commit`] after the writer aggregated it (or already had it). Dropping a
/// `VerifiedVote` without committing it (the writer failed, or the block left the fork tree
/// before the vote reached it) removes the mark again, so the next copy of the vote is verified
/// and handed to the writer instead of being discarded as a duplicate.
pub(crate) struct VerifiedVote {
    vote: Box<VoteMessage>,
    mark: Option<(Arc<VoteTarget>, BlsPublicKey)>,
}

impl VerifiedVote {
    fn new(vote: Box<VoteMessage>, target: Arc<VoteTarget>) -> Self {
        let key = BlsPublicKey::from(vote.finalizer_key);
        Self {
            vote,
            mark: Some((target, key)),
        }
    }

    pub(crate) fn vote(&self) -> &VoteMessage {
        &self.vote
    }

    /// Keeps the voted mark: the chain writer aggregated the vote or already had it.
    pub(crate) fn commit(mut self) {
        self.mark = None;
    }
}

impl Drop for VerifiedVote {
    fn drop(&mut self) {
        if let Some((target, key)) = self.mark.take() {
            target.unmark_voted(&key);
        }
    }
}

impl std::fmt::Debug for VerifiedVote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedVote")
            .field("vote", &self.vote)
            .field("committed", &self.mark.is_none())
            .finish()
    }
}

/// Sent to the vote consumer (the chain writer bridge) by the workers.
#[derive(Debug)]
pub(crate) enum VoteEvent {
    /// A vote that passed verification against a known block; already relayed.
    Verified(VerifiedVote),
    /// A vote rejected for an unknown finalizer key or a bad signature (its peer is closing).
    Rejected,
}

/// Relays a newly verified vote to every peer except the one it came from.
pub(crate) type VoteRelay = Arc<dyn Fn(&VoteMessage, &VotePeer) + Send + Sync>;

/// `(lib, head)` block numbers of the chain, read without the chain writer.
pub(crate) type ChainView = Arc<dyn Fn() -> (u32, u32) + Send + Sync>;

struct Job {
    peer: VotePeer,
    vote: Box<VoteMessage>,
    block_num: u32,
    received: Instant,
    /// Inbound byte budget held while the vote waits for verification (PRR-050), released
    /// once it is verified or moved to the early-vote buffer.
    charge: Option<InboundCharge>,
}

struct Buffered {
    peer: VotePeer,
    vote: Box<VoteMessage>,
    block_num: u32,
    received: Instant,
}

/// Per-connection vote counts and the early-vote buffer (Spring `num_messages` and `index`).
#[derive(Default)]
struct VoteState {
    /// Votes each connection has queued or buffered.
    counts: HashMap<u64, u32>,
    next_seq: u64,
    buffered: BTreeMap<u64, Buffered>,
    /// Buffered votes by `(received, seq)`: expiry follows the time a vote arrived, not its
    /// buffer sequence number (a vote buffered again after its block left the fork tree keeps
    /// its original arrival time but gets a new, larger sequence number).
    by_time: BTreeSet<(Instant, u64)>,
    by_block: HashMap<Checksum256, BTreeSet<u64>>,
    by_conn: HashMap<u64, BTreeSet<u64>>,
    purged_lib: u32,
}

impl VoteState {
    fn release(&mut self, conn: u64) {
        if let Some(n) = self.counts.get_mut(&conn) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.counts.remove(&conn);
            }
        }
    }

    fn remove(&mut self, seq: u64) -> Option<Buffered> {
        let b = self.buffered.remove(&seq)?;
        self.by_time.remove(&(b.received, seq));
        if let Some(set) = self.by_block.get_mut(&b.vote.block_id) {
            set.remove(&seq);
            if set.is_empty() {
                self.by_block.remove(&b.vote.block_id);
            }
        }
        if let Some(set) = self.by_conn.get_mut(&b.peer.id()) {
            set.remove(&seq);
            if set.is_empty() {
                self.by_conn.remove(&b.peer.id());
            }
        }
        Some(b)
    }

    /// Drops buffered votes at or below `lib` and votes received `too_old` ago or earlier.
    /// Returns how many.
    fn purge(&mut self, now: Instant, lib: u32, too_old: Duration) -> usize {
        let mut drop_seqs: Vec<u64> = self
            .by_time
            .iter()
            .take_while(|(received, _)| now.saturating_duration_since(*received) >= too_old)
            .map(|&(_, s)| s)
            .collect();
        if lib > self.purged_lib {
            self.purged_lib = lib;
            drop_seqs.extend(
                self.buffered
                    .iter()
                    .filter(|(_, b)| b.block_num <= lib)
                    .map(|(&s, _)| s),
            );
        }
        let mut n = 0;
        for seq in drop_seqs {
            if let Some(b) = self.remove(seq) {
                self.release(b.peer.id());
                n += 1;
            }
        }
        n
    }

    /// Removes every buffered vote of `conn`.
    fn remove_connection(&mut self, conn: u64) -> usize {
        let seqs: Vec<u64> = self
            .by_conn
            .get(&conn)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        for &seq in &seqs {
            let _ = self.remove(seq);
        }
        seqs.len()
    }

    /// Makes room for one more buffered vote: the connection holding the most buffered votes
    /// loses its oldest one. Returns `true` if a vote was evicted.
    fn evict_one(&mut self) -> bool {
        let Some(seq) = self
            .by_conn
            .iter()
            .max_by_key(|(_, s)| s.len())
            .and_then(|(_, s)| s.first().copied())
        else {
            return false;
        };
        match self.remove(seq) {
            Some(b) => {
                self.release(b.peer.id());
                true
            }
            None => false,
        }
    }

    fn insert(&mut self, b: Buffered) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.by_block
            .entry(b.vote.block_id)
            .or_default()
            .insert(seq);
        self.by_conn.entry(b.peer.id()).or_default().insert(seq);
        self.by_time.insert((b.received, seq));
        self.buffered.insert(seq, b);
    }

    fn take_block(&mut self, block_id: &Checksum256) -> Vec<Buffered> {
        let seqs: Vec<u64> = self
            .by_block
            .get(block_id)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        seqs.into_iter().filter_map(|s| self.remove(s)).collect()
    }
}

struct Shared {
    cfg: VoteProcessorConfig,
    targets: Arc<VoteTargetRegistry>,
    chain: ChainView,
    stats: Arc<PeerRegistry>,
    relay: VoteRelay,
    out_tx: tokio_mpsc::UnboundedSender<VoteEvent>,
    state: Mutex<VoteState>,
    prepared: PreparedCache,
    queued: AtomicUsize,
    verified: AtomicU64,
}

impl Shared {
    fn publish_gauges(&self, st: &VoteState) {
        self.stats.set_vote_gauges(
            self.queued.load(Ordering::Relaxed) as u64,
            st.buffered.len() as u64,
        );
    }

    fn release(&self, conn: u64) {
        let mut st = lock(&self.state);
        st.release(conn);
        self.publish_gauges(&st);
    }

    fn process(&self, job: Job) {
        self.queued.fetch_sub(1, Ordering::Relaxed);
        let Job {
            peer,
            vote,
            block_num,
            received,
            charge,
        } = job;
        // Once the writer bridge has exited no verification result can be
        // used. Release each queued charge without doing BLS work at shutdown.
        if self.out_tx.is_closed() || peer.control.is_closing() {
            self.release(peer.id());
            return;
        }
        let (lib, _) = (self.chain)();
        if block_num <= lib {
            self.stats.record_vote_below_lib();
            self.release(peer.id());
            return;
        }
        let target = match self.targets.get(&vote.block_id) {
            Some(t) => t,
            None => {
                let mut st = lock(&self.state);
                // Re-checked under the buffer lock: a target published meanwhile drains the
                // buffer under this same lock, so the vote is either seen there or found here.
                if let Some(t) = self.targets.get(&vote.block_id) {
                    drop(st);
                    t
                } else {
                    let now = Instant::now();
                    let mut dropped = st.purge(now, lib, self.cfg.too_old);
                    if peer.control.is_closing() {
                        // `close_peer` marks the connection closing before it drops the
                        // connection's buffered votes, so nothing is buffered after that.
                        st.release(peer.id());
                    } else if now.saturating_duration_since(received) >= self.cfg.too_old {
                        st.release(peer.id());
                        dropped += 1;
                    } else {
                        while st.buffered.len() >= self.cfg.max_early_votes.max(1) {
                            if !st.evict_one() {
                                break;
                            }
                            dropped += 1;
                        }
                        st.insert(Buffered {
                            peer,
                            vote,
                            block_num,
                            received,
                        });
                    }
                    self.publish_gauges(&st);
                    drop(st);
                    drop(charge);
                    if dropped > 0 {
                        self.stats.record_votes_early_dropped(dropped as u64);
                    }
                    return;
                }
            }
        };
        let verdict = target.verify(&vote, &self.prepared);
        drop(charge);
        // Ordered so observers never see a half-handled vote: the stats and the sender's
        // closing are recorded before the event is queued, and the connection's quota is
        // released and `verified` counted only after it, so whoever sees the event sees the
        // stats, and whoever sees the quota or `verified` finds the event already queued.
        match verdict {
            TargetVerdict::Accepted => {
                (self.relay)(&vote, &peer);
                self.stats.record_vote_verified();
                // A send to a stopped consumer drops the event, which rolls the mark back.
                let _ = self
                    .out_tx
                    .send(VoteEvent::Verified(VerifiedVote::new(vote, target)));
                self.verified.fetch_add(1, Ordering::Relaxed);
                self.release(peer.id());
            }
            TargetVerdict::Duplicate => self.release(peer.id()),
            TargetVerdict::UnknownFinalizer | TargetVerdict::InvalidSignature => {
                self.stats.record_vote_rejected();
                let why = if verdict == TargetVerdict::UnknownFinalizer {
                    "has a finalizer key outside the block's finalizer policies"
                } else {
                    "has an invalid BLS signature"
                };
                self.close_peer(
                    &peer,
                    GoAwayReason::Validation,
                    &format!(
                        "Savanna vote on #{} {} {why}",
                        target.block_num(),
                        vote.block_id
                    ),
                );
                // `close_peer` already dropped the connection's quota.
                let _ = self.out_tx.send(VoteEvent::Rejected);
            }
        }
    }

    /// Closes `peer` (Spring `connection::close(false)`, no `go_away_message`) and drops its
    /// buffered votes.
    fn close_peer(&self, peer: &VotePeer, reason: GoAwayReason, detail: &str) {
        let first = peer.control.disconnect(reason);
        {
            let mut st = lock(&self.state);
            let removed = st.remove_connection(peer.id());
            st.counts.remove(&peer.id());
            self.publish_gauges(&st);
            if removed > 0 {
                self.stats.record_votes_early_dropped(removed as u64);
            }
        }
        if first {
            tracing::warn!("P2P    {peer} disconnected ({reason:?}): {detail}");
        }
    }
}

struct ProcessorInner {
    shared: Arc<Shared>,
    // None wakes one worker for graceful shutdown, even if a peer still
    // holds a processor clone. Losing all senders also terminates the pool.
    job_tx: std_mpsc::Sender<Option<Job>>,
}

impl ProcessorInner {
    fn enqueue(&self, job: Job) -> bool {
        self.shared.queued.fetch_add(1, Ordering::Relaxed);
        if self.job_tx.send(Some(job)).is_err() {
            self.shared.queued.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    /// A target was published: queue the votes buffered for it (they stay counted).
    fn on_target(&self, block_id: &Checksum256) {
        let ready = {
            let mut st = lock(&self.shared.state);
            if !st.by_block.contains_key(block_id) {
                return;
            }
            st.take_block(block_id)
        };
        for b in ready {
            let conn = b.peer.id();
            let queued = self.enqueue(Job {
                peer: b.peer,
                vote: b.vote,
                block_num: b.block_num,
                received: b.received,
                charge: None,
            });
            if !queued {
                lock(&self.shared.state).release(conn);
            }
        }
    }
}

/// Owned by the runtime, separate from the processor clones held by peers.
/// Keeping only a weak reference preserves automatic shutdown on startup
/// errors and when there is no peer service.
pub(crate) struct VoteWorkers {
    processor: Weak<ProcessorInner>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl VoteWorkers {
    pub(crate) fn is_empty(&self) -> bool {
        self.threads.is_empty()
    }

    /// Call from the blocking pool once peer intake has stopped. Join every
    /// worker even if one panicked, returning the first panic to the runtime.
    pub(crate) fn join(self) -> std::thread::Result<()> {
        if let Some(processor) = self.processor.upgrade() {
            for _ in &self.threads {
                let _ = processor.job_tx.send(None);
            }
        }
        let mut result = Ok(());
        for thread in self.threads {
            let joined = thread.join();
            if result.is_ok() {
                result = joined;
            }
        }
        result
    }
}

/// Verifies peer Savanna votes on its own bounded thread pool (PRR-046); see the module docs.
#[derive(Clone)]
pub(crate) struct VoteProcessor {
    inner: Arc<ProcessorInner>,
}

impl std::fmt::Debug for VoteProcessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoteProcessor")
            .field("queued", &self.queued())
            .field("buffered", &self.buffered())
            .finish()
    }
}

impl VoteProcessor {
    /// Starts `cfg.threads` verification threads. Verified votes and rejections are sent to the
    /// returned receiver. Keep the worker handles for deterministic runtime shutdown.
    pub(crate) fn start(
        cfg: VoteProcessorConfig,
        targets: Arc<VoteTargetRegistry>,
        chain: ChainView,
        stats: Arc<PeerRegistry>,
        relay: VoteRelay,
    ) -> (Self, tokio_mpsc::UnboundedReceiver<VoteEvent>, VoteWorkers) {
        let (out_tx, out_rx) = tokio_mpsc::unbounded_channel();
        let (job_tx, job_rx) = std_mpsc::channel::<Option<Job>>();
        let shared = Arc::new(Shared {
            cfg,
            targets: Arc::clone(&targets),
            chain,
            stats,
            relay,
            out_tx,
            state: Mutex::new(VoteState::default()),
            prepared: PreparedCache::default(),
            queued: AtomicUsize::new(0),
            verified: AtomicU64::new(0),
        });
        shared.stats.set_vote_threads(cfg.threads as u64);
        let job_rx = Arc::new(Mutex::new(job_rx));
        // `cfg.threads == 0` starts no thread: `submit` drops every vote (Spring `vote-threads
        // = 0`).
        let mut threads = Vec::new();
        for i in 0..cfg.threads {
            let shared = Arc::clone(&shared);
            let job_rx = Arc::clone(&job_rx);
            let spawned = std::thread::Builder::new()
                .name(format!("antelope-vote-{i}"))
                .spawn(move || {
                    loop {
                        let job = { lock(&job_rx).recv() };
                        let Ok(Some(job)) = job else { break };
                        shared.process(job);
                    }
                });
            match spawned {
                Ok(thread) => threads.push(thread),
                Err(e) => {
                    tracing::error!("failed to start Savanna vote verification thread {i}: {e}")
                }
            }
        }
        let inner = Arc::new(ProcessorInner { shared, job_tx });
        let weak: Weak<ProcessorInner> = Arc::downgrade(&inner);
        targets.set_listener(Box::new(move |id| {
            if let Some(inner) = weak.upgrade() {
                inner.on_target(id);
            }
        }));
        let workers = VoteWorkers {
            processor: Arc::downgrade(&inner),
            threads,
        };
        (Self { inner }, out_rx, workers)
    }

    /// Accepts one peer vote without blocking: drops it if it is at or below LIB or too far
    /// ahead, closes the connection if it exceeds its vote quota, otherwise queues it for a
    /// verification thread.
    pub(crate) fn submit(
        &self,
        peer: &VotePeer,
        vote: Box<VoteMessage>,
        charge: Option<InboundCharge>,
    ) -> VoteSubmit {
        let shared = &self.inner.shared;
        if shared.cfg.threads == 0 {
            // Spring `net_plugin` with `p2p_accept_votes == false`: "dropping vote".
            shared.stats.record_vote_dropped_disabled();
            return VoteSubmit::Disabled;
        }
        if shared.out_tx.is_closed() {
            return VoteSubmit::Stopped;
        }
        if peer.control.is_closing() {
            return VoteSubmit::PeerClosing;
        }
        let block_num = BlockHeader::num_from_id(&vote.block_id);
        let (lib, head) = (shared.chain)();
        if block_num <= lib {
            shared.stats.record_vote_below_lib();
            return VoteSubmit::BelowLib;
        }
        if block_num > head.saturating_add(shared.cfg.max_blocks_ahead) {
            shared.stats.record_vote_far_ahead();
            return VoteSubmit::TooFarAhead;
        }
        {
            let mut st = lock(&shared.state);
            let count = st.counts.entry(peer.id()).or_insert(0);
            *count = count.saturating_add(1);
            if *count > shared.cfg.max_votes_per_connection {
                let n = *count;
                drop(st);
                shared.stats.record_vote_max_exceeded();
                shared.close_peer(
                    peer,
                    GoAwayReason::FatalOther,
                    &format!(
                        "exceeded max votes per connection {n} > {}",
                        shared.cfg.max_votes_per_connection
                    ),
                );
                return VoteSubmit::MaxExceeded;
            }
        }
        let queued = self.inner.enqueue(Job {
            peer: peer.clone(),
            vote,
            block_num,
            received: Instant::now(),
            charge,
        });
        let st = lock(&shared.state);
        shared.publish_gauges(&st);
        drop(st);
        if queued {
            VoteSubmit::Queued
        } else {
            lock(&shared.state).release(peer.id());
            VoteSubmit::Stopped
        }
    }

    /// Votes waiting for a verification thread.
    pub(crate) fn queued(&self) -> usize {
        self.inner.shared.queued.load(Ordering::Relaxed)
    }

    /// Votes waiting for their block.
    pub(crate) fn buffered(&self) -> usize {
        lock(&self.inner.shared.state).buffered.len()
    }

    /// Votes buffered for `block_id`.
    #[cfg(test)]
    pub(crate) fn buffered_for(&self, block_id: &Checksum256) -> usize {
        lock(&self.inner.shared.state)
            .by_block
            .get(block_id)
            .map_or(0, BTreeSet::len)
    }

    /// Votes `peer` has queued or buffered.
    #[cfg(test)]
    pub(crate) fn outstanding(&self, peer: &VotePeer) -> u32 {
        lock(&self.inner.shared.state)
            .counts
            .get(&peer.id())
            .copied()
            .unwrap_or(0)
    }

    /// Votes verified as valid by the worker threads so far.
    #[cfg(test)]
    pub(crate) fn verified(&self) -> u64 {
        self.inner.shared.verified.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_finality::{BlsSecretKey, FinalizerAuthority, bls_sign_vote};
    use antelope_primitives::{WireBlsPublicKey, WireBlsSignature};
    use std::sync::atomic::AtomicU32;
    use tokio::sync::watch;

    /// `(voted block, inbound peer excluded from the relay)`.
    type Relayed = (Checksum256, Option<SocketAddr>);

    struct Fixture {
        sks: Vec<BlsSecretKey>,
        policy: Arc<FinalizerPolicy>,
        targets: Arc<VoteTargetRegistry>,
        lib: Arc<AtomicU32>,
        head: Arc<AtomicU32>,
        stats: Arc<PeerRegistry>,
        relayed: Arc<Mutex<Vec<Relayed>>>,
        /// A valid G2 signature over an unrelated digest, signed once (signing is slow in
        /// debug builds and the flood tests need thousands of forged votes).
        forged_sig: WireBlsSignature,
    }

    fn fixture() -> Fixture {
        let sks: Vec<BlsSecretKey> = (1u8..=3)
            .map(|i| BlsSecretKey::from_seed(&[i.wrapping_mul(29); 32]).unwrap())
            .collect();
        let policy = Arc::new(FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        });
        let forged_sig =
            WireBlsSignature::from(bls_sign_vote(&sks[0], &Checksum256([0xEE; 32]), true).unwrap());
        Fixture {
            forged_sig,
            sks,
            policy,
            targets: Arc::new(VoteTargetRegistry::default()),
            lib: Arc::new(AtomicU32::new(100)),
            head: Arc::new(AtomicU32::new(110)),
            stats: Arc::new(PeerRegistry::new()),
            relayed: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn start(
        f: &Fixture,
        cfg: VoteProcessorConfig,
    ) -> (VoteProcessor, tokio_mpsc::UnboundedReceiver<VoteEvent>) {
        let (lib, head) = (Arc::clone(&f.lib), Arc::clone(&f.head));
        let relayed = Arc::clone(&f.relayed);
        let (processor, events, _workers) = VoteProcessor::start(
            cfg,
            Arc::clone(&f.targets),
            Arc::new(move || (lib.load(Ordering::Relaxed), head.load(Ordering::Relaxed))),
            Arc::clone(&f.stats),
            Arc::new(move |v: &VoteMessage, p: &VotePeer| {
                lock(&relayed).push((v.block_id, p.exclude_inbound()));
            }),
        );
        (processor, events)
    }

    #[test]
    fn shutdown_joins_workers_and_closes_intake_with_a_remaining_peer() {
        let f = fixture();
        let (vp, _events, workers) = VoteProcessor::start(
            VoteProcessorConfig {
                threads: 3,
                ..Default::default()
            },
            Arc::clone(&f.targets),
            Arc::new(|| (100, 110)),
            Arc::clone(&f.stats),
            Arc::new(|_, _| {}),
        );
        assert_eq!(workers.threads.len(), 3);
        let (p, _close) = peer(9100);
        let id = block_id(105, 1);
        let peer_processor = vp.clone();
        drop(vp);
        workers.join().unwrap();
        assert_eq!(
            peer_processor.submit(&p, vote(&f, id, 0, true), None),
            VoteSubmit::Stopped
        );
        assert_eq!(peer_processor.queued(), 0);
        assert_eq!(peer_processor.outstanding(&p), 0);
    }

    #[test]
    fn shutdown_skips_verification_of_the_backlog_after_the_bridge_exits() {
        let f = fixture();
        let (entered, started) = std_mpsc::channel();
        let (resume, release) = std_mpsc::channel();
        let release = Mutex::new(release);
        let (vp, events, workers) = VoteProcessor::start(
            VoteProcessorConfig {
                threads: 1,
                ..Default::default()
            },
            Arc::clone(&f.targets),
            Arc::new(|| (100, 110)),
            Arc::clone(&f.stats),
            Arc::new(move |_, _| {
                entered.send(()).unwrap();
                lock(&release)
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }),
        );
        let (p, _close) = peer(9101);
        let id = block_id(105, 1);
        publish(&f, id);
        assert_eq!(
            vp.submit(&p, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        started.recv_timeout(Duration::from_secs(10)).unwrap();
        // The first worker is parked in the relay. A second, distinct vote
        // must be released without verification after the bridge goes away.
        assert_eq!(
            vp.submit(&p, vote(&f, id, 1, true), None),
            VoteSubmit::Queued
        );
        drop(events);
        assert_eq!(
            vp.submit(&p, vote(&f, id, 2, true), None),
            VoteSubmit::Stopped
        );
        resume.send(()).unwrap();
        drop(resume);
        workers.join().unwrap();
        assert_eq!(vp.verified(), 1);
        assert_eq!(vp.queued(), 0);
        assert_eq!(vp.outstanding(&p), 0);
    }

    #[test]
    fn shutdown_releases_worker_owned_resources_before_returning() {
        let f = fixture();
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("blocks");
        let log = crate::block_log::BlockLog::open(&path).unwrap();
        let (entered, started) = std_mpsc::channel();
        let (resume, release) = std_mpsc::channel();
        let release = Mutex::new(release);
        let (vp, _events, workers) = VoteProcessor::start(
            VoteProcessorConfig {
                threads: 3,
                ..Default::default()
            },
            Arc::clone(&f.targets),
            Arc::new(|| (100, 110)),
            Arc::clone(&f.stats),
            Arc::new(move |_, _| {
                let _keep_log_alive = &log;
                entered.send(()).unwrap();
                lock(&release)
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }),
        );
        let (p, _close) = peer(9102);
        let id = block_id(105, 1);
        publish(&f, id);
        assert_eq!(
            vp.submit(&p, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        started.recv_timeout(Duration::from_secs(10)).unwrap();
        // Closing the last sender is insufficient. A worker still executing a
        // relay callback owns the only remaining reference to the block log.
        drop(vp);
        assert!(crate::block_log::BlockLog::open(&path).is_err());
        resume.send(()).unwrap();
        workers.join().unwrap();
        let _reopened = crate::block_log::BlockLog::open(&path).unwrap();
    }

    fn block_id(num: u32, salt: u8) -> Checksum256 {
        let mut b = [salt; 32];
        b[..4].copy_from_slice(&num.to_be_bytes());
        Checksum256(b)
    }

    fn digest_of(id: &Checksum256) -> Checksum256 {
        let mut d = id.0;
        d[31] ^= 0x5A;
        Checksum256(d)
    }

    fn publish(f: &Fixture, id: Checksum256) {
        let policy = Arc::clone(&f.policy);
        let _ = f.targets.publish(id, || {
            VoteTarget::new(BlockHeader::num_from_id(&id), digest_of(&id), policy, None)
        });
    }

    fn vote(f: &Fixture, id: Checksum256, signer: usize, strong: bool) -> Box<VoteMessage> {
        let sk = &f.sks[signer];
        Box::new(VoteMessage {
            block_id: id,
            strong,
            finalizer_key: WireBlsPublicKey::from(sk.public_key()),
            sig: WireBlsSignature::from(bls_sign_vote(sk, &digest_of(&id), strong).unwrap()),
        })
    }

    /// A well-formed vote from finalizer `signer` whose signature is a finalizer's valid
    /// signature over another digest: it decodes and passes the subgroup checks, then fails the
    /// pairing.
    fn forged_vote(f: &Fixture, id: Checksum256, signer: usize) -> Box<VoteMessage> {
        Box::new(VoteMessage {
            block_id: id,
            strong: true,
            finalizer_key: WireBlsPublicKey::from(f.sks[signer].public_key()),
            sig: f.forged_sig,
        })
    }

    fn peer(port: u16) -> (VotePeer, watch::Receiver<Option<GoAwayReason>>) {
        let (control, close_rx) = InboundPeerControl::with_close_receiver();
        (
            VotePeer::inbound(SocketAddr::from(([127, 0, 0, 1], port)), control),
            close_rx,
        )
    }

    fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !cond() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn drain(rx: &mut tokio_mpsc::UnboundedReceiver<VoteEvent>) -> (Vec<VoteMessage>, usize) {
        let (mut ok, mut rejected) = (Vec::new(), 0);
        while let Ok(ev) = rx.try_recv() {
            match ev {
                VoteEvent::Verified(v) => {
                    ok.push(v.vote().clone());
                    // As the chain writer bridge does once the writer aggregated the vote.
                    v.commit();
                }
                VoteEvent::Rejected => rejected += 1,
            }
        }
        (ok, rejected)
    }

    /// PRR-046: votes at or below LIB and votes far above head are dropped on arrival, with no
    /// verification, no quota use and no penalty.
    #[test]
    fn prr046_votes_at_or_below_lib_and_far_ahead_are_dropped_without_verification() {
        let f = fixture();
        let (vp, mut rx) = start(&f, VoteProcessorConfig::default());
        let (p, close_rx) = peer(9001);
        for num in [1, 99, 100] {
            let id = block_id(num, 1);
            publish(&f, id);
            // Even a forged vote is not looked at.
            assert_eq!(
                vp.submit(&p, forged_vote(&f, id, 0), None),
                VoteSubmit::BelowLib
            );
        }
        let far = block_id(110 + MAX_VOTE_BLOCKS_AHEAD_OF_HEAD + 1, 1);
        assert_eq!(
            vp.submit(&p, forged_vote(&f, far, 0), None),
            VoteSubmit::TooFarAhead
        );
        assert_eq!(vp.outstanding(&p), 0);
        assert_eq!(vp.queued(), 0);
        assert_eq!(vp.buffered(), 0);
        let s = f.stats.stats();
        assert_eq!(s.votes_dropped_below_lib, 3, "{s:?}");
        assert_eq!(s.votes_dropped_far_ahead, 1, "{s:?}");
        assert_eq!(s.votes_rejected_invalid, 0, "{s:?}");
        assert!(close_rx.borrow().is_none(), "no penalty for stale votes");
        assert!(drain(&mut rx).0.is_empty());
    }

    /// PRR-046: a forged signature or a key outside the policy closes the connection without a
    /// go_away, is reported as rejected, and never reaches the vote consumer.
    #[test]
    fn prr046_invalid_signature_or_unknown_key_closes_the_connection() {
        let f = fixture();
        let (vp, mut rx) = start(&f, VoteProcessorConfig::default());
        let id = block_id(105, 3);
        publish(&f, id);

        let (bad_sig, bad_sig_rx) = peer(9002);
        assert_eq!(
            vp.submit(&bad_sig, forged_vote(&f, id, 0), None),
            VoteSubmit::Queued
        );
        wait_until("bad-signature peer closed", || {
            bad_sig_rx.borrow().is_some()
        });
        assert_eq!(*bad_sig_rx.borrow(), Some(GoAwayReason::Validation));

        let (bad_key, bad_key_rx) = peer(9003);
        let outsider = BlsSecretKey::from_seed(&[0x77; 32]).unwrap();
        let unknown = Box::new(VoteMessage {
            block_id: id,
            strong: true,
            finalizer_key: WireBlsPublicKey::from(outsider.public_key()),
            sig: WireBlsSignature::from(bls_sign_vote(&outsider, &digest_of(&id), true).unwrap()),
        });
        assert_eq!(vp.submit(&bad_key, unknown, None), VoteSubmit::Queued);
        wait_until("unknown-key peer closed", || bad_key_rx.borrow().is_some());

        // Anything else from a closing connection is dropped unread.
        assert_eq!(
            vp.submit(&bad_sig, vote(&f, id, 0, true), None),
            VoteSubmit::PeerClosing
        );
        wait_until("rejections reported", || {
            f.stats.stats().votes_rejected_invalid == 2
        });
        let (ok, rejected) = drain(&mut rx);
        assert!(ok.is_empty(), "invalid votes must not reach the writer");
        assert_eq!(rejected, 2);
        assert!(f.relayed.lock().unwrap().is_empty());
    }

    /// PRR-046: a valid vote is relayed (except to its sender) and handed to the consumer once;
    /// the same vote from another peer is a duplicate that costs no pairing and no penalty.
    #[test]
    fn prr046_valid_votes_are_verified_relayed_once_and_duplicates_are_free() {
        let f = fixture();
        let (vp, mut rx) = start(&f, VoteProcessorConfig::default());
        let id = block_id(106, 4);
        publish(&f, id);
        let (a, a_rx) = peer(9004);
        let (b, b_rx) = peer(9005);
        assert_eq!(
            vp.submit(&a, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        wait_until("first vote verified", || vp.verified() == 1);
        assert_eq!(
            vp.submit(&b, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        assert_eq!(
            vp.submit(&b, vote(&f, id, 1, false), None),
            VoteSubmit::Queued
        );
        wait_until("weak vote verified", || vp.verified() == 2);
        wait_until("queue drained", || {
            vp.queued() == 0 && vp.outstanding(&b) == 0
        });
        let (ok, rejected) = drain(&mut rx);
        assert_eq!(rejected, 0);
        assert_eq!(ok.len(), 2);
        assert_eq!(
            *f.relayed.lock().unwrap(),
            vec![
                (id, Some(SocketAddr::from(([127, 0, 0, 1], 9004)))),
                (id, Some(SocketAddr::from(([127, 0, 0, 1], 9005))))
            ]
        );
        assert!(a_rx.borrow().is_none() && b_rx.borrow().is_none());
    }

    /// PRR-046: more than 2500 votes queued or buffered by one connection closes it and drops
    /// its buffered votes (Spring `max_exceeded`).
    #[test]
    fn prr046_connection_exceeding_the_vote_quota_is_closed() {
        let f = fixture();
        let (vp, _rx) = start(&f, VoteProcessorConfig::default());
        let (p, close_rx) = peer(9006);
        let mut last = VoteSubmit::Queued;
        let mut sent = 0u32;
        while last == VoteSubmit::Queued {
            // Unknown ids within the window: they all wait in the early buffer.
            let id = block_id(101 + sent % 1_000, (sent / 1_000) as u8 + 0x10);
            last = vp.submit(&p, forged_vote(&f, id, 0), None);
            sent += 1;
            assert!(sent <= MAX_VOTES_PER_CONNECTION + 1, "quota never enforced");
        }
        assert_eq!(last, VoteSubmit::MaxExceeded);
        assert_eq!(sent, MAX_VOTES_PER_CONNECTION + 1);
        assert_eq!(*close_rx.borrow(), Some(GoAwayReason::FatalOther));
        wait_until("flood flushed", || vp.queued() == 0);
        assert_eq!(
            vp.buffered(),
            0,
            "a closed connection's buffered votes are dropped"
        );
        assert_eq!(f.stats.stats().votes_max_exceeded, 1);
    }

    /// PRR-046: connections flooding the early-vote buffer with votes for random block ids
    /// evict their own votes, never an honest peer's; the honest early vote is verified and
    /// delivered once its block is published. Before PRR-046 the 256-block buffer was FIFO
    /// across all peers.
    #[test]
    fn prr046_early_vote_flood_does_not_evict_honest_early_votes() {
        let f = fixture();
        let cfg = VoteProcessorConfig {
            max_early_votes: 512,
            // Only eviction is under test here, not expiry (slow debug runs take seconds).
            too_old: Duration::from_secs(600),
            ..VoteProcessorConfig::default()
        };
        let (vp, mut rx) = start(&f, cfg);
        let honest_block = block_id(107, 5);
        let (honest, honest_rx) = peer(9007);
        assert_eq!(
            vp.submit(&honest, vote(&f, honest_block, 2, true), None),
            VoteSubmit::Queued
        );
        wait_until("honest vote buffered", || {
            vp.buffered_for(&honest_block) == 1
        });

        let mut flooders = Vec::new();
        for (i, port) in (9010..9014).enumerate() {
            let (fp, rx) = peer(port);
            for n in 0..2_000u32 {
                let id = block_id(101 + n % 1_000, 0x40 + i as u8 + (n / 1_000) as u8 * 8);
                assert_eq!(
                    vp.submit(&fp, forged_vote(&f, id, 0), None),
                    VoteSubmit::Queued
                );
            }
            flooders.push((fp, rx));
        }
        // `queued()` drops as a worker picks a job, before it is buffered or counted as
        // dropped: wait until every vote (the flood and the honest one, 8001 in all) ended up
        // in one of the two. An evicted vote leaves the buffer before it is counted, so the sum
        // only reaches the total once all of the work is done.
        wait_until("flood processed", || {
            vp.queued() == 0
                && f.stats.stats().votes_early_dropped + vp.buffered() as u64 > 4 * 2_000
        });
        assert!(vp.buffered() <= 512, "buffer bounded: {}", vp.buffered());
        assert_eq!(
            vp.buffered_for(&honest_block),
            1,
            "honest early vote evicted"
        );
        assert!(f.stats.stats().votes_early_dropped >= 4 * 2_000 - 512);

        publish(&f, honest_block);
        wait_until("honest vote verified", || vp.verified() == 1);
        let (ok, rejected) = drain(&mut rx);
        assert_eq!(rejected, 0);
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].block_id, honest_block);
        assert!(honest_rx.borrow().is_none());
        assert_eq!(vp.outstanding(&honest), 0);
        for (fp, _) in &flooders {
            assert!(vp.outstanding(fp) <= 512);
        }
    }

    /// PRR-046: buffered early votes expire after five seconds and release their quota.
    #[test]
    fn prr046_early_votes_expire_and_release_their_quota() {
        let f = fixture();
        // Long enough that a worker delayed by a loaded machine still buffers the votes before
        // they expire; the test then sleeps past it.
        let cfg = VoteProcessorConfig {
            too_old: Duration::from_secs(2),
            ..VoteProcessorConfig::default()
        };
        let (vp, _rx) = start(&f, cfg);
        let (p, _close) = peer(9020);
        let id = block_id(108, 6);
        assert_eq!(
            vp.submit(&p, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        wait_until("buffered", || vp.buffered() == 1);
        std::thread::sleep(Duration::from_millis(2_200));
        // The next early vote purges the expired one.
        assert_eq!(
            vp.submit(&p, vote(&f, block_id(109, 6), 0, true), None),
            VoteSubmit::Queued
        );
        wait_until("expired vote purged", || {
            vp.buffered_for(&id) == 0 && vp.buffered() == 1
        });
        assert_eq!(vp.outstanding(&p), 1);
        // Votes below a new LIB are purged too.
        f.lib.store(109, Ordering::Relaxed);
        assert_eq!(
            vp.submit(&p, vote(&f, block_id(110, 6), 0, true), None),
            VoteSubmit::Queued
        );
        wait_until("below-LIB vote purged", || {
            vp.buffered_for(&block_id(109, 6)) == 0 && vp.buffered() == 1
        });
        assert_eq!(vp.outstanding(&p), 1);
    }

    /// PRR-046: a verified vote whose hand-off to the chain writer failed (dropped without
    /// `commit`) does not leave its finalizer marked as voted, so the next copy of the vote is
    /// verified and handed over again instead of being discarded as a duplicate forever. Once a
    /// vote is committed, later copies are free duplicates.
    #[test]
    fn prr046_vote_mark_rolls_back_unless_the_writer_took_the_vote() {
        let f = fixture();
        let (vp, mut rx) = start(&f, VoteProcessorConfig::default());
        let id = block_id(105, 9);
        publish(&f, id);
        let (a, _a_close) = peer(9031);
        let (b, _b_close) = peer(9032);
        let (c, _c_close) = peer(9033);

        assert_eq!(
            vp.submit(&a, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        wait_until("first copy verified", || vp.verified() == 1);
        // The writer never aggregated it (failed hand-off): the event is dropped uncommitted.
        match rx.try_recv() {
            Ok(VoteEvent::Verified(v)) => drop(v),
            other => panic!("expected a verified vote, got {other:?}"),
        }

        assert_eq!(
            vp.submit(&b, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        wait_until("second copy processed", || {
            vp.queued() == 0 && vp.outstanding(&b) == 0
        });
        assert_eq!(
            vp.verified(),
            2,
            "a copy of a vote the writer never got must be verified and handed over again"
        );
        let (ok, rejected) = drain(&mut rx); // commits it
        assert_eq!((ok.len(), rejected), (1, 0));

        assert_eq!(
            vp.submit(&c, vote(&f, id, 0, true), None),
            VoteSubmit::Queued
        );
        wait_until("third copy processed", || {
            vp.queued() == 0 && vp.outstanding(&c) == 0
        });
        assert_eq!(vp.verified(), 2, "a committed vote's copies are duplicates");
        assert_eq!(drain(&mut rx).0.len(), 0);
    }

    /// PRR-046: early votes expire by the time they arrived, not by buffer order. A vote put
    /// back into the buffer (its block left the fork tree) gets a newer sequence number than a
    /// fresh vote but keeps its old arrival time; it must still expire on time.
    #[test]
    fn prr046_early_votes_expire_by_arrival_time_not_buffer_order() {
        let f = fixture();
        let (p, _close) = peer(9034);
        let now = Instant::now();
        let too_old = Duration::from_secs(5);
        let mut state = VoteState::default();
        // Buffered first (lower seq), received just now.
        state.insert(Buffered {
            peer: p.clone(),
            vote: vote(&f, block_id(107, 1), 0, true),
            block_num: 107,
            received: now,
        });
        // Re-buffered later (higher seq) but received 10 s ago.
        let stale_id = block_id(108, 1);
        state.insert(Buffered {
            peer: p.clone(),
            vote: vote(&f, stale_id, 0, true),
            block_num: 108,
            received: now.checked_sub(Duration::from_secs(10)).unwrap_or(now),
        });
        *state.counts.entry(p.id()).or_default() += 2;

        assert_eq!(state.purge(now, 100, too_old), 1, "the stale vote expires");
        assert!(!state.by_block.contains_key(&stale_id));
        assert_eq!(state.buffered.len(), 1);
        assert_eq!(state.counts.get(&p.id()).copied(), Some(1));
        assert_eq!(state.by_time.len(), 1);
    }

    /// PRR-046: `vote-threads = 0` disables vote processing as in Spring: no worker thread,
    /// peer votes are dropped on arrival (no verification, no relay, no penalty), and the
    /// pool size is exported.
    #[test]
    fn prr046_zero_vote_threads_disables_vote_processing() {
        let f = fixture();
        let (vp, mut rx) = start(
            &f,
            VoteProcessorConfig {
                threads: 0,
                ..VoteProcessorConfig::default()
            },
        );
        assert_eq!(f.stats.stats().vote_threads, 0);
        let id = block_id(106, 7);
        publish(&f, id);
        let (p, close_rx) = peer(9035);
        assert_eq!(
            vp.submit(&p, vote(&f, id, 0, true), None),
            VoteSubmit::Disabled
        );
        assert_eq!(vp.queued(), 0);
        assert_eq!(vp.outstanding(&p), 0);
        assert_eq!(vp.verified(), 0);
        assert!(f.relayed.lock().unwrap().is_empty());
        assert!(close_rx.borrow().is_none());
        assert_eq!(f.stats.stats().votes_dropped_disabled, 1);
        assert!(rx.try_recv().is_err());

        let f2 = fixture();
        let (_vp2, _rx2) = start(&f2, VoteProcessorConfig::default());
        assert_eq!(f2.stats.stats().vote_threads, 4);
    }
}

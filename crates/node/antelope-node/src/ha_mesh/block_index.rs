//! Validated block index of a validating threshold cosigner (PRR-068 Stage B).
//!
//! Spring finalizers only sign after evaluating their OWN `block_state`: `finalizer::decide_vote`
//! runs on a block this node validated, and `my_finalizers_t::maybe_vote` signs the strong
//! digest it computed itself. A validating `[ha_mesh]` cosigner (a standby producer) does the
//! same: it cosigns a `ThresholdSignRequest` only for a block whose header state its own chain
//! writer committed, and derives the safety record it persists from that header state with
//! `decide_vote_for_core` instead of trusting the leader's `proposed_fsi`.
//!
//! [`HaValidatedBlockIndex`] holds the header states of the blocks this node committed. It is
//! fed from the local finalizer job stream (every committed block's header-state `Arc`, a
//! pointer copy). Like Spring `fork_database::advance_root` it drops every block that is not
//! the last irreversible block or one of its descendants; it also drops blocks too old to be
//! cosigned ([`HaValidatedBlockIndex::with_max_slot_age`]) and keeps at most
//! [`HA_VALIDATED_BLOCK_INDEX_CAP`] entries. A cosign request waits on it (bounded by
//! `threshold_cosign_wait_ms`) for a block that is still being applied.
//!
//! [`HaBlockIngest`] is the node-side hook used around it: the leader reads the raw signed
//! block it votes on (sent as the mandatory raw trailer of the request), and a cosigner that
//! has not applied that block yet submits the trailer through the normal block validation path.
//!
//! Zero `unsafe` code throughout.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::Duration;

use antelope_finality::SavannaBlockHeaderState;
use antelope_primitives::{BlockHeader, Checksum256};
use tokio::sync::Notify;

/// Largest number of header states the index keeps (oldest evicted first).
pub const HA_VALIDATED_BLOCK_INDEX_CAP: usize = 4_096;

/// Header states of the blocks this node validated and committed, keyed by `(block_num, id)`.
#[derive(Clone, Default)]
pub struct HaValidatedBlockIndex {
    inner: Arc<IndexInner>,
}

#[derive(Default)]
struct IndexInner {
    state: RwLock<IndexState>,
    notify: Notify,
    /// Entries more than this many slots behind the newest indexed slot are dropped.
    max_slot_age: Option<u32>,
}

#[derive(Default)]
struct IndexState {
    blocks: BTreeMap<(u32, Checksum256), Arc<SavannaBlockHeaderState>>,
    /// Highest last irreversible block seen; entries below it are pruned.
    lib_floor: u32,
    /// Id of the block at `lib_floor`, as the block that advanced it saw it. Entries that do
    /// not descend from it are pruned.
    lib_id: Option<Checksum256>,
    /// Newest block timestamp slot indexed.
    newest_slot: u32,
}

impl IndexState {
    /// Whether `hs` is the last irreversible block or one of its descendants (Spring keeps
    /// only those in its fork database after `advance_root`).
    fn descends_from_lib(&self, hs: &SavannaBlockHeaderState) -> bool {
        let num = hs.block_num();
        if num < self.lib_floor {
            return false;
        }
        let Some(lib_id) = self.lib_id else {
            return true;
        };
        if num == self.lib_floor {
            hs.block_id() == lib_id
        } else {
            hs.core().extends(&lib_id)
        }
    }
}

/// Id of the last irreversible block as `hs` sees it.
fn lib_id_seen_by(hs: &SavannaBlockHeaderState) -> Option<Checksum256> {
    let lib = hs.last_final_block_num();
    if hs.block_num() == lib {
        return Some(hs.block_id());
    }
    hs.core().get_block_reference(lib).ok().map(|r| r.block_id)
}

impl std::fmt::Debug for HaValidatedBlockIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.read();
        f.debug_struct("HaValidatedBlockIndex")
            .field("len", &st.blocks.len())
            .field("lib_floor", &st.lib_floor)
            .finish()
    }
}

impl HaValidatedBlockIndex {
    /// Creates an empty index.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty index that also drops every entry more than `slots` block slots behind
    /// the newest indexed block (a block that old can no longer be cosigned).
    #[must_use]
    pub fn with_max_slot_age(slots: u32) -> Self {
        Self {
            inner: Arc::new(IndexInner {
                max_slot_age: Some(slots),
                ..IndexInner::default()
            }),
        }
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, IndexState> {
        self.inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records the header state of a block this node committed and wakes every waiter. A new
    /// last irreversible block prunes every entry that is not it or one of its descendants; a
    /// block that is not one of them is not indexed. Entries too old to be cosigned are
    /// dropped too.
    pub fn insert(&self, hs: Arc<SavannaBlockHeaderState>) {
        {
            let mut st = self
                .inner
                .state
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let lib = hs.last_final_block_num();
            if lib > st.lib_floor || st.lib_id.is_none() {
                let advanced = lib > st.lib_floor;
                st.lib_floor = st.lib_floor.max(lib);
                if st.lib_floor == lib {
                    st.lib_id = lib_id_seen_by(&hs);
                }
                if advanced {
                    let blocks = std::mem::take(&mut st.blocks);
                    let kept: BTreeMap<_, _> = blocks
                        .into_iter()
                        .filter(|(_, e)| st.descends_from_lib(e))
                        .collect();
                    st.blocks = kept;
                }
            }
            if st.descends_from_lib(&hs) {
                st.newest_slot = st.newest_slot.max(hs.timestamp().as_u32());
                st.blocks.insert((hs.block_num(), hs.block_id()), hs);
            }
            if let Some(max_age) = self.inner.max_slot_age {
                let oldest = st.newest_slot.saturating_sub(max_age);
                st.blocks.retain(|_, e| e.timestamp().as_u32() >= oldest);
            }
            while st.blocks.len() > HA_VALIDATED_BLOCK_INDEX_CAP {
                st.blocks.pop_first();
            }
        }
        self.inner.notify.notify_waiters();
    }

    /// Header state of `block_id`, if this node validated it.
    #[must_use]
    pub fn get(&self, block_id: &Checksum256) -> Option<Arc<SavannaBlockHeaderState>> {
        self.read()
            .blocks
            .get(&(BlockHeader::num_from_id(block_id), *block_id))
            .cloned()
    }

    /// Whether `block_id` is indexed.
    #[must_use]
    pub fn contains(&self, block_id: &Checksum256) -> bool {
        self.read()
            .blocks
            .contains_key(&(BlockHeader::num_from_id(block_id), *block_id))
    }

    /// Highest last irreversible block number seen (entries below it were pruned).
    #[must_use]
    pub fn lib_floor(&self) -> u32 {
        self.read().lib_floor
    }

    /// Number of indexed header states.
    #[must_use]
    pub fn len(&self) -> usize {
        self.read().blocks.len()
    }

    /// Whether the index is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.read().blocks.is_empty()
    }

    /// Waits up to `timeout` for `block_id` to be indexed.
    pub async fn wait_for(
        &self,
        block_id: &Checksum256,
        timeout: Duration,
    ) -> Option<Arc<SavannaBlockHeaderState>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // Register for the wake-up before checking, so an insert between the check and
            // the await is never missed.
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(hs) = self.get(block_id) {
                return Some(hs);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.get(block_id);
            }
        }
    }
}

/// Boxed future returned by [`HaBlockIngest::ingest_raw_block`].
pub type HaIngestFuture = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'static>>;

/// Node-side block hooks of the threshold cosigning path (implemented by the node runtime).
pub trait HaBlockIngest: Send + Sync + 'static {
    /// Raw `fc::raw` signed block `block_id` from the local block store (leader side: attached
    /// as the raw trailer of a `ThresholdSignRequest`). Called on the finalizer thread.
    fn raw_block(&self, block_id: &Checksum256) -> Option<Vec<u8>>;

    /// Submits a raw signed block received in a `ThresholdSignRequest` trailer through the
    /// normal block validation path (cosigner side). Once the block is committed its header
    /// state reaches the [`HaValidatedBlockIndex`].
    fn ingest_raw_block(&self, raw_signed_block: Vec<u8>) -> HaIngestFuture;
}

/// Late-bound [`HaBlockIngest`] shared by the `[ha_mesh]` service and its threshold signer:
/// the node runtime installs it once its chain writer is running.
#[derive(Clone, Default)]
pub struct HaBlockIngestSlot(Arc<OnceLock<Arc<dyn HaBlockIngest>>>);

impl std::fmt::Debug for HaBlockIngestSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaBlockIngestSlot")
            .field("installed", &self.0.get().is_some())
            .finish()
    }
}

impl HaBlockIngestSlot {
    /// Installs `ingest`; `false` if one was already installed (the first one stays).
    pub fn install(&self, ingest: Arc<dyn HaBlockIngest>) -> bool {
        self.0.set(ingest).is_ok()
    }

    /// The installed hook, if any.
    #[must_use]
    pub fn get(&self) -> Option<&Arc<dyn HaBlockIngest>> {
        self.0.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::producer::tests::{build_genesis_state, sign_empty_child};
    use antelope_primitives::{BlockSlot, TimingSpec};

    fn chain(len: u32) -> Vec<Arc<SavannaBlockHeaderState>> {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, _, sk_a, _) = build_genesis_state();
        let mut out = vec![Arc::new(gen_hs.clone())];
        let (mut parent, mut valid) = (gen_hs, gen_valid);
        for i in 1..=len {
            let (hs, v, _) =
                sign_empty_child(&parent, BlockSlot(100 + i), &sk_a, None, &valid, &timing);
            out.push(Arc::new(hs.clone()));
            parent = hs;
            valid = v;
        }
        out
    }

    #[test]
    fn index_keeps_validated_blocks_and_tracks_the_lib_floor() {
        let blocks = chain(3);
        let index = HaValidatedBlockIndex::new();
        for hs in &blocks {
            index.insert(Arc::clone(hs));
        }
        assert_eq!(index.len(), 4);
        assert!(index.contains(&blocks[2].block_id()));
        assert_eq!(index.lib_floor(), blocks[3].last_final_block_num());
        let unknown = Checksum256::from_bytes([0xAB; 32]);
        assert!(index.get(&unknown).is_none());
    }

    /// A strong QC claim on `block_num` (the builder does not check the QC signature).
    fn strong_qc(block_num: u32) -> antelope_primitives::Qc {
        use antelope_primitives::{DynamicBitset, Qc, QcSig, WireBlsSignature};
        Qc {
            block_num,
            active_policy_sig: QcSig {
                strong_votes: Some(DynamicBitset::new(3)),
                weak_votes: None,
                sig: WireBlsSignature([0u8; WireBlsSignature::LEN]),
            },
            pending_policy_sig: None,
        }
    }

    /// Spring `fork_database::advance_root` parity: once the last irreversible block moves, a
    /// fork block above its number that does not descend from it is dropped, and a later
    /// such block is not indexed.
    #[test]
    fn index_drops_blocks_that_do_not_descend_from_the_lib() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (g, g_valid, _, sk, _) = build_genesis_state();
        let (a, a_valid, _) = sign_empty_child(&g, BlockSlot(101), &sk, None, &g_valid, &timing);
        // Main chain on A with strong QC claims (slots 102..=105) moves the LIB past A.
        let mut chain = Vec::new();
        let (mut parent, mut valid) = (a.clone(), a_valid.clone());
        for slot in 102..=105 {
            let qc = strong_qc(parent.block_num());
            let (hs, v, _) =
                sign_empty_child(&parent, BlockSlot(slot), &sk, Some(qc), &valid, &timing);
            chain.push(hs.clone());
            parent = hs;
            valid = v;
        }
        // A fork on A without QCs (slots 106..=110), its tip numbered above the LIB.
        let mut fork = Vec::new();
        let (mut parent, mut valid) = (a.clone(), a_valid);
        for slot in 106..=110 {
            let (hs, v, _) = sign_empty_child(&parent, BlockSlot(slot), &sk, None, &valid, &timing);
            fork.push(Arc::new(hs.clone()));
            parent = hs;
            valid = v;
        }
        let lib = chain.last().unwrap().last_final_block_num();
        let fork_tip = Arc::clone(fork.last().unwrap());
        assert!(
            lib > a.block_num() && fork_tip.block_num() > lib,
            "LIB #{lib} is past A #{}, below the fork tip #{}",
            a.block_num(),
            fork_tip.block_num()
        );

        let index = HaValidatedBlockIndex::new();
        let (g, a) = (Arc::new(g), Arc::new(a));
        for hs in [&g, &a].into_iter().chain(&fork) {
            index.insert(Arc::clone(hs));
        }
        assert!(index.contains(&fork_tip.block_id()), "no LIB past A yet");
        for hs in &chain {
            index.insert(Arc::new(hs.clone()));
        }
        assert_eq!(index.lib_floor(), lib);
        assert!(!index.contains(&g.block_id()), "below the LIB");
        for hs in &fork {
            assert!(
                !index.contains(&hs.block_id()),
                "fork block #{} does not descend from the LIB",
                hs.block_num()
            );
        }
        for hs in chain.iter().filter(|hs| hs.block_num() >= lib) {
            assert!(index.contains(&hs.block_id()), "#{}", hs.block_num());
        }
        index.insert(Arc::clone(&fork_tip));
        assert!(
            !index.contains(&fork_tip.block_id()),
            "a non-descendant is not indexed"
        );
    }

    /// A finality stall does not grow the index past the blocks that can still be cosigned.
    #[test]
    fn index_drops_blocks_older_than_the_slot_age_bound() {
        let blocks = chain(6);
        let index = HaValidatedBlockIndex::with_max_slot_age(2);
        for hs in &blocks {
            index.insert(Arc::clone(hs));
        }
        let newest = blocks.last().unwrap().timestamp().as_u32();
        for hs in &blocks {
            assert_eq!(
                index.contains(&hs.block_id()),
                hs.timestamp().as_u32() + 2 >= newest,
                "slot {}",
                hs.timestamp().as_u32()
            );
        }
        assert_eq!(index.len(), 3);
    }

    #[tokio::test]
    async fn wait_for_wakes_on_insert_and_times_out_otherwise() {
        let blocks = chain(1);
        let index = HaValidatedBlockIndex::new();
        let hs = Arc::clone(&blocks[1]);
        let id = hs.block_id();
        assert!(
            index
                .wait_for(&id, Duration::from_millis(20))
                .await
                .is_none(),
            "nothing indexed yet"
        );
        let writer = index.clone();
        let inserter = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            writer.insert(hs);
        });
        let found = index.wait_for(&id, Duration::from_secs(30)).await;
        inserter.await.unwrap();
        assert_eq!(found.map(|h| h.block_id()), Some(id));
    }
}

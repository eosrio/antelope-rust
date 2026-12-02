//! Structurally shared $O(N)$ Savanna `FinalityCore` (`finality_core.{hpp,cpp}`).
//!
//! Unlike Spring C++, which copies `std::vector<block_ref>` and `std::vector<qc_link>`
//! on every block (`O(N^2)` memory across an `N`-block stalled finality fork),
//! [`FinalityCore`] backs both chains with an `Arc`-shared persistent random-access
//! Myers skip-stack ([`PersistentChain`]):
//! - `push` / `clone`: **`O(1)`** time and **`O(1)`** allocation (zero vector cloning).
//! - indexed lookup (`get_block_reference`, `get_qc_link_from`): **`O(log N)`** worst-case.
//! - steady-state memory with bounded front compaction: **`O(1)`**.
//! - stalled-fork memory across `N` unfinalized blocks: **`O(N)`** total.
//! - iterative `Drop` prevents call-stack overflow when dropping arbitrarily deep forks.

use std::sync::Arc;

use antelope_crypto::{MerkleTree, SavannaMerkle, sha256};
use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::engine::{FinalityError, QcClaim, QcLink};
use crate::safety::BlockRef;

#[derive(Debug)]
struct ChainNode<T> {
    abs_index: usize,
    value: T,
    prev: Option<Arc<Self>>,
    jump: Option<Arc<Self>>,
    jump_dist: usize,
}

/// Persistent `Arc`-shared random-access sequence backed by a Myers skip-stack with
/// front-trimming (`start`) and bounded compaction.
#[derive(Debug)]
pub struct PersistentChain<T> {
    tail: Option<Arc<ChainNode<T>>>,
    start: usize,
    total_len: usize,
}

impl<T> Clone for PersistentChain<T> {
    fn clone(&self) -> Self {
        Self {
            tail: self.tail.clone(),
            start: self.start,
            total_len: self.total_len,
        }
    }
}

impl<T> Default for PersistentChain<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for PersistentChain<T> {
    fn drop(&mut self) {
        // Iteratively unwind uniquely owned nodes so dropping a 10,000+ block stalled fork
        // never overflows the thread stack.
        let mut cursor = self.tail.take();
        while let Some(arc) = cursor {
            match Arc::try_unwrap(arc) {
                Ok(mut node) => {
                    // Drop the skip pointer first (it points deeper into the same spine),
                    // then step iteratively to `prev`.
                    let _ = node.jump.take();
                    cursor = node.prev.take();
                }
                Err(_) => break,
            }
        }
    }
}

impl<T> PersistentChain<T> {
    /// Creates an empty persistent chain.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tail: None,
            start: 0,
            total_len: 0,
        }
    }

    /// Returns the number of live (untrimmed) elements in this chain.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.total_len - self.start
    }

    /// Returns `true` if there are no live elements.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends `value` in `O(1)` time and `O(1)` allocation without cloning existing nodes.
    #[must_use]
    pub fn push_back(&self, value: T) -> Self {
        let abs_index = self.total_len;
        let (jump, jump_dist) = match &self.tail {
            None => (None, 0),
            Some(p) => match (&p.jump, p.jump.as_ref().and_then(|j1| j1.jump.as_ref())) {
                (Some(j1), Some(j2)) if p.jump_dist == j1.jump_dist => {
                    (Some(Arc::clone(j2)), 1 + p.jump_dist + j1.jump_dist)
                }
                _ => (Some(Arc::clone(p)), 1),
            },
        };
        let node = Arc::new(ChainNode {
            abs_index,
            value,
            prev: self.tail.clone(),
            jump,
            jump_dist,
        });
        Self {
            tail: Some(node),
            start: self.start,
            total_len: self.total_len + 1,
        }
    }

    /// Drops `count` elements from the logical front in `O(1)` time.
    ///
    /// Returns `None` if `count > self.len()`.
    #[must_use]
    pub fn drop_front(&self, count: usize) -> Option<Self> {
        if count > self.len() {
            return None;
        }
        let new_start = self.start + count;
        if new_start == self.total_len {
            Some(Self::new())
        } else {
            Some(Self {
                tail: self.tail.clone(),
                start: new_start,
                total_len: self.total_len,
            })
        }
    }

    /// Returns the logical element at `index` (`0 <= index < self.len()`) in `O(log N)` time.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len() {
            return None;
        }
        let target_abs = self.start + index;
        let mut cursor = self.tail.as_deref()?;
        while cursor.abs_index > target_abs {
            if let Some(j) = cursor.jump.as_deref()
                && j.abs_index >= target_abs
            {
                cursor = j;
            } else {
                cursor = cursor.prev.as_deref()?;
            }
        }
        debug_assert_eq!(cursor.abs_index, target_abs);
        Some(&cursor.value)
    }

    /// Returns the logical first element (`index == 0`) in `O(log N)` time.
    #[must_use]
    pub fn front(&self) -> Option<&T> {
        self.get(0)
    }

    /// Returns the logical last element in `O(1)` time.
    #[must_use]
    pub fn back(&self) -> Option<&T> {
        if self.is_empty() {
            None
        } else {
            self.tail.as_deref().map(|n| &n.value)
        }
    }

    /// Collects borrowed references to all live elements in front-to-back order (`O(live_len)`).
    #[must_use]
    pub fn to_ref_vec(&self) -> Vec<&T> {
        let count = self.len();
        if count == 0 {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count);
        let mut cursor = self.tail.as_deref();
        while let Some(node) = cursor {
            if node.abs_index < self.start {
                break;
            }
            out.push(&node.value);
            if node.abs_index == self.start {
                break;
            }
            cursor = node.prev.as_deref();
        }
        out.reverse();
        out
    }

    /// Returns the internal trimmed-prefix depth (useful for structural-sharing metrics/tests).
    #[must_use]
    pub const fn dead_prefix_len(&self) -> usize {
        self.start
    }
}

impl<T: Clone> PersistentChain<T> {
    /// Builds a compacted chain from an iterator of elements.
    #[must_use]
    pub fn from_vec(items: Vec<T>) -> Self {
        let mut chain = Self::new();
        for item in items {
            chain = chain.push_back(item);
        }
        chain
    }

    /// Detaches dead prefix nodes once `start > 64 && start > live_len` so steady-state
    /// following keeps `O(1)` retained memory while stalled forks (`start == 0`) never copy.
    #[must_use]
    pub fn compact_if_needed(self) -> Self {
        const COMPACT_MIN_DEAD: usize = 64;
        if self.start > COMPACT_MIN_DEAD && self.start > self.len() {
            let live: Vec<T> = self.to_ref_vec().into_iter().cloned().collect();
            Self::from_vec(live)
        } else {
            self
        }
    }

    /// Copies all live elements into a contiguous `Vec<T>`.
    #[must_use]
    pub fn to_vec(&self) -> Vec<T> {
        self.to_ref_vec().into_iter().cloned().collect()
    }
}

impl<T: PartialEq> PartialEq for PersistentChain<T> {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        self.to_ref_vec() == other.to_ref_vec()
    }
}

impl<T: Eq> Eq for PersistentChain<T> {}

impl<T: Serialize> Serialize for PersistentChain<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let refs = self.to_ref_vec();
        refs.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de> + Clone> Deserialize<'de> for PersistentChain<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let items = Vec::<T>::deserialize(deserializer)?;
        Ok(Self::from_vec(items))
    }
}

impl<T: FcEncode> FcEncode for PersistentChain<T> {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        let refs = self.to_ref_vec();
        let len =
            u32::try_from(refs.len()).map_err(|_| CodecError::ArrayTooLarge { len: refs.len() })?;
        writer.write_varuint32(len);
        for item in refs {
            item.fc_encode(writer)?;
        }
        Ok(())
    }
}

impl<T: FcDecode + Clone> FcDecode for PersistentChain<T> {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let items = Vec::<T>::fc_decode(reader)?;
        Ok(Self::from_vec(items))
    }
}

/// Summary produced by [`FinalityCore::next_metadata`] (`eosio::chain::core_metadata`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct CoreMetadata {
    /// Updated last irreversible (final) block number.
    pub last_final_block_num: u32,
    /// Updated latest QC claim block number.
    pub latest_qc_claim_block_num: u32,
}

/// Savanna two-chain finality state (`eosio::chain::finality_core`).
///
/// Enforces all 9 Spring `finality_core.hpp:73-87` invariants while using structurally
/// shared `Arc` skip-chains for `links` and `refs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityCore {
    links: PersistentChain<QcLink>,
    refs: PersistentChain<BlockRef>,
    /// Set and used ONLY for the Savanna genesis finality core; always `BlockSlot::ZERO`
    /// on all descendant cores (`finality_core.cpp:293`).
    genesis_timestamp: BlockSlot,
}

impl FinalityCore {
    /// Constructs a genesis finality core (`finality_core::create_core_for_genesis_block`).
    #[must_use]
    pub fn create_for_genesis_block(block_id: Checksum256, timestamp: BlockSlot) -> Self {
        let block_num = BlockHeader::num_from_id(&block_id);
        let links = PersistentChain::new().push_back(QcLink {
            source_block_num: block_num,
            target_block_num: block_num,
            is_strong: false,
        });
        Self {
            links,
            refs: PersistentChain::new(),
            genesis_timestamp: timestamp,
        }
    }

    /// Constructs and validates a [`FinalityCore`] from decoded parts (e.g. a v8 snapshot),
    /// enforcing all 9 Spring `finality_core.hpp:73-87` invariants.
    pub fn from_parts(
        links: Vec<QcLink>,
        refs: Vec<BlockRef>,
        genesis_timestamp: BlockSlot,
    ) -> Result<Self, FinalityError> {
        if links.is_empty() {
            return Err(FinalityError::InvalidTransition {
                reason: "finality_core.links cannot be empty",
            });
        }

        let first_link = links[0];
        let last_link = links[links.len() - 1];
        let last_final_bn = first_link.target_block_num;
        let current_bn = last_link.source_block_num;

        if last_final_bn > first_link.source_block_num
            || first_link.source_block_num > last_link.target_block_num
        {
            return Err(FinalityError::InvalidTransition {
                reason: "finality_core violated invariant 2 (LIB <= links.front.source <= latest_qc_claim)",
            });
        }

        // Every link must certify a block at or before its own source (`target <= source`),
        // preventing out-of-range `refs` lookups and panics on crafted snapshots.
        for link in &links {
            if link.target_block_num > link.source_block_num {
                return Err(FinalityError::InvalidTransition {
                    reason: "finality_core.links entry has target_block_num > source_block_num",
                });
            }
        }

        for pair in links.windows(2) {
            if pair[0].source_block_num.checked_add(1) != Some(pair[1].source_block_num)
                || pair[0].target_block_num > pair[1].target_block_num
            {
                return Err(FinalityError::InvalidTransition {
                    reason: "finality_core.links must be contiguous in source_block_num and non-decreasing in target_block_num",
                });
            }
        }

        if refs.is_empty() {
            if links.len() != 1
                || last_link.target_block_num != last_link.source_block_num
                || last_link.source_block_num != last_final_bn
            {
                return Err(FinalityError::InvalidTransition {
                    reason: "genesis finality_core with empty refs must have single self-referential link",
                });
            }
        } else {
            // For any non-genesis core, every non-initial link and the latest QC claim MUST
            // strictly precede `current_block_num` so `latest_qc_claim` always resolves in `refs`
            // covering `[last_final_block_num, current_block_num)`.
            if last_link.target_block_num >= current_bn {
                return Err(FinalityError::InvalidTransition {
                    reason: "non-genesis finality_core latest_qc_claim.block_num must be < current_block_num",
                });
            }
            for link in &links[1..] {
                if link.target_block_num >= link.source_block_num {
                    return Err(FinalityError::InvalidTransition {
                        reason: "non-genesis finality_core link target_block_num must be < source_block_num",
                    });
                }
            }
            if refs[0].block_num != last_final_bn {
                return Err(FinalityError::InvalidTransition {
                    reason: "finality_core.refs.front().block_num must equal last_final_block_num",
                });
            }
            if refs[refs.len() - 1].block_num.checked_add(1) != Some(current_bn) {
                return Err(FinalityError::InvalidTransition {
                    reason: "finality_core.refs.back().block_num + 1 must equal current_block_num",
                });
            }
            let expected_refs_len =
                current_bn
                    .checked_sub(last_final_bn)
                    .ok_or(FinalityError::InvalidTransition {
                        reason: "finality_core current_block_num < last_final_block_num",
                    })? as usize;
            if refs.len() != expected_refs_len {
                return Err(FinalityError::InvalidTransition {
                    reason: "finality_core.refs length must equal current_block_num - last_final_block_num",
                });
            }
            for r in &refs {
                if BlockHeader::num_from_id(&r.block_id) != r.block_num {
                    return Err(FinalityError::InvalidTransition {
                        reason: "finality_core.refs entry block_num does not match block_id prefix",
                    });
                }
            }
            for pair in refs.windows(2) {
                if pair[0].block_num.checked_add(1) != Some(pair[1].block_num)
                    || pair[0].timestamp >= pair[1].timestamp
                {
                    return Err(FinalityError::InvalidTransition {
                        reason: "finality_core.refs must be contiguous in block_num and strictly increasing in timestamp",
                    });
                }
            }
        }

        Ok(Self {
            links: PersistentChain::from_vec(links),
            refs: PersistentChain::from_vec(refs),
            genesis_timestamp,
        })
    }

    /// Returns `true` iff this core represents the Savanna genesis block (`refs.is_empty()`).
    #[must_use]
    pub const fn is_genesis_core(&self) -> bool {
        self.refs.is_empty()
    }

    /// Returns the block number of the block owning this finality core.
    #[must_use]
    pub fn current_block_num(&self) -> u32 {
        self.links
            .back()
            .expect("FinalityCore invariant: links is non-empty")
            .source_block_num
    }

    /// Returns the last irreversible (final) block number (`links.front().target_block_num`).
    #[must_use]
    pub fn last_final_block_num(&self) -> u32 {
        self.links
            .front()
            .expect("FinalityCore invariant: links is non-empty")
            .target_block_num
    }

    /// Returns the timestamp of the last final block (`finality_core.cpp:70-73`).
    #[must_use]
    pub fn last_final_block_timestamp(&self) -> BlockSlot {
        if self.is_genesis_core() {
            self.genesis_timestamp
        } else {
            self.refs
                .front()
                .expect("FinalityCore invariant: non-genesis refs is non-empty")
                .timestamp
        }
    }

    /// Returns the latest QC claim recorded by this core (`links.back()`).
    #[must_use]
    pub fn latest_qc_claim(&self) -> QcClaim {
        let back = self
            .links
            .back()
            .expect("FinalityCore invariant: links is non-empty");
        QcClaim {
            block_num: back.target_block_num,
            is_strong: back.is_strong,
        }
    }

    /// Returns `true` if the latest QC claim is strong.
    #[must_use]
    pub fn latest_qc_is_strong(&self) -> bool {
        self.latest_qc_claim().is_strong
    }

    /// Returns the timestamp of the latest QC block for voting liveness checks
    /// (`finality_core.cpp:93-97`: returns `genesis_timestamp` on genesis core).
    #[must_use]
    pub fn latest_qc_block_timestamp(&self) -> BlockSlot {
        if self.is_genesis_core() {
            self.genesis_timestamp
        } else {
            self.get_block_reference(self.latest_qc_claim().block_num)
                .expect("FinalityCore invariant: latest_qc_claim is in refs")
                .timestamp
        }
    }

    /// Returns `blk_ref.finality_digest` for `compute_finality_digest()`
    /// (`Checksum256::ZERO` on genesis core, matching `block_header_state.cpp:42-49`).
    #[must_use]
    pub fn latest_qc_claim_finality_digest(&self) -> Checksum256 {
        if self.is_genesis_core() {
            Checksum256::ZERO
        } else {
            self.get_block_reference(self.latest_qc_claim().block_num)
                .expect("FinalityCore invariant: latest_qc_claim is in refs")
                .finality_digest
        }
    }

    /// Returns `blk_ref.timestamp` for `compute_finality_digest()`
    /// (`BlockSlot::ZERO` on genesis core, matching `block_header_state.cpp:42-50`).
    #[must_use]
    pub fn latest_qc_claim_timestamp(&self) -> BlockSlot {
        if self.is_genesis_core() {
            BlockSlot::ZERO
        } else {
            self.get_block_reference(self.latest_qc_claim().block_num)
                .expect("FinalityCore invariant: latest_qc_claim is in refs")
                .timestamp
        }
    }

    /// Returns the genesis timestamp field (`BlockSlot::ZERO` for non-genesis cores).
    #[must_use]
    pub const fn genesis_timestamp(&self) -> BlockSlot {
        self.genesis_timestamp
    }

    /// Returns the underlying structurally shared QC link chain.
    #[must_use]
    pub const fn links(&self) -> &PersistentChain<QcLink> {
        &self.links
    }

    /// Returns the underlying structurally shared ancestor [`BlockRef`] chain.
    #[must_use]
    pub const fn refs(&self) -> &PersistentChain<BlockRef> {
        &self.refs
    }

    /// Returns `true` iff `block_id` is a reversible/final ancestor in `[LIB, current_block_num)`
    /// matching `finality_core::extends` (`finality_core.cpp:104-111`).
    #[must_use]
    pub fn extends(&self, block_id: &Checksum256) -> bool {
        let block_num = BlockHeader::num_from_id(block_id);
        if block_num >= self.last_final_block_num() && block_num < self.current_block_num() {
            self.get_block_reference(block_num)
                .is_ok_and(|r| r.block_id == *block_id)
        } else {
            false
        }
    }

    /// Returns `true` iff `candidate_block_num` is the Savanna genesis block number
    /// (`finality_core.cpp:118-124`).
    #[must_use]
    pub fn is_genesis_block_num(&self, candidate_block_num: u32) -> bool {
        let front = self
            .links
            .front()
            .expect("FinalityCore invariant: links is non-empty");
        front.source_block_num == front.target_block_num
            && front.source_block_num == candidate_block_num
    }

    /// Retrieves the [`BlockRef`] at `block_num` (`last_final_block_num <= block_num < current_block_num`)
    /// in `O(log N)` time (`finality_core.cpp:131-148`).
    pub fn get_block_reference(&self, block_num: u32) -> Result<&BlockRef, FinalityError> {
        let lib = self.last_final_block_num();
        if block_num < lib || block_num >= self.current_block_num() {
            return Err(FinalityError::InvalidTransition {
                reason: "block_num out of finality_core.refs range [LIB, current_block_num)",
            });
        }
        let idx = (block_num - lib) as usize;
        self.refs.get(idx).ok_or(FinalityError::InvalidTransition {
            reason: "finality_core.refs index out of bounds",
        })
    }

    /// Retrieves the [`QcLink`] whose `source_block_num == block_num`
    /// (`links.front().source_block_num <= block_num <= current_block_num`) in `O(log N)` time.
    pub fn get_qc_link_from(&self, block_num: u32) -> Result<&QcLink, FinalityError> {
        let front_src = self
            .links
            .front()
            .ok_or(FinalityError::InvalidTransition {
                reason: "finality_core.links is empty",
            })?
            .source_block_num;
        if block_num < front_src || block_num > self.current_block_num() {
            return Err(FinalityError::InvalidTransition {
                reason: "block_num out of finality_core.links range",
            });
        }
        let idx = (block_num - front_src) as usize;
        self.links.get(idx).ok_or(FinalityError::InvalidTransition {
            reason: "finality_core.links index out of bounds",
        })
    }

    /// Computes the Savanna `reversible_blocks_mroot` over `refs[1..]`
    /// (`finality_core.cpp:155-177`).
    pub fn get_reversible_blocks_mroot(&self) -> Result<Checksum256, FinalityError> {
        if self.refs.len() <= 1 {
            return Ok(Checksum256::ZERO);
        }
        let refs = self.refs.to_ref_vec();
        let mut digests = Vec::with_capacity(refs.len() - 1);
        for pair in refs.windows(2) {
            let parent = pair[0];
            let child = pair[1];
            let mut writer = FcWriter::new();
            child.block_num.fc_encode(&mut writer)?;
            child.timestamp.fc_encode(&mut writer)?;
            child.finality_digest.fc_encode(&mut writer)?;
            parent.timestamp.fc_encode(&mut writer)?;
            digests.push(sha256(&writer.into_bytes()));
        }
        Ok(SavannaMerkle.root(&digests))
    }

    fn compute_new_block_numbers(&self, claim: QcClaim) -> Result<(u32, u32), FinalityError> {
        if claim.block_num > self.current_block_num() {
            return Err(FinalityError::InvalidTransition {
                reason: "qc_claim block_num exceeds current_block_num",
            });
        }
        if claim < self.latest_qc_claim() {
            return Err(FinalityError::InvalidTransition {
                reason: "qc_claim regressed relative to latest_qc_claim",
            });
        }

        let front_source = self
            .links
            .front()
            .expect("FinalityCore invariant: links is non-empty")
            .source_block_num;

        if !claim.is_strong {
            return Ok((self.last_final_block_num(), front_source));
        }

        // Two-chain finality advance (`finality_core.cpp:224-251`).
        let link = self.get_qc_link_from(claim.block_num)?;
        Ok((link.target_block_num, link.source_block_num))
    }

    /// Computes next `(last_final_block_num, latest_qc_claim_block_num)` without allocating a
    /// new core (`finality_core.cpp:254-269`).
    pub fn next_metadata(&self, claim: QcClaim) -> Result<CoreMetadata, FinalityError> {
        let (new_lib, _new_front_src) = self.compute_new_block_numbers(claim)?;
        Ok(CoreMetadata {
            last_final_block_num: new_lib,
            latest_qc_claim_block_num: claim.block_num,
        })
    }

    /// Advances the finality core by one block (`finality_core.cpp:282-382`) using `O(1)`
    /// structural sharing (and amortized `O(1)` bounded compaction).
    pub fn next(&self, current_block: BlockRef, claim: QcClaim) -> Result<Self, FinalityError> {
        if BlockHeader::num_from_id(&current_block.block_id) != current_block.block_num {
            return Err(FinalityError::InvalidTransition {
                reason: "current_block.block_num does not match block_id prefix",
            });
        }
        let cur_bn = self.current_block_num();
        if current_block.block_num != cur_bn {
            return Err(FinalityError::InvalidTransition {
                reason: "current_block.block_num must equal core.current_block_num()",
            });
        }
        if let Some(last_ref) = self.refs.back() {
            if last_ref.block_num.checked_add(1) != Some(current_block.block_num) {
                return Err(FinalityError::InvalidTransition {
                    reason: "current_block.block_num must immediately follow refs.back()",
                });
            }
            if last_ref.timestamp >= current_block.timestamp {
                return Err(FinalityError::InvalidTransition {
                    reason: "current_block.timestamp must strictly exceed refs.back().timestamp",
                });
            }
        }

        let (new_lib, new_links_front_src) = self.compute_new_block_numbers(claim)?;
        let old_links_front_src = self
            .links
            .front()
            .expect("FinalityCore invariant: links is non-empty")
            .source_block_num;
        let links_drop = (new_links_front_src - old_links_front_src) as usize;
        let next_source_bn = cur_bn
            .checked_add(1)
            .ok_or(FinalityError::InvalidTransition {
                reason: "block number overflow in finality_core::next",
            })?;

        let next_links = self
            .links
            .drop_front(links_drop)
            .ok_or(FinalityError::InvalidTransition {
                reason: "links front-drop out of range",
            })?
            .push_back(QcLink {
                source_block_num: next_source_bn,
                target_block_num: claim.block_num,
                is_strong: claim.is_strong,
            })
            .compact_if_needed();

        let refs_drop = (new_lib - self.last_final_block_num()) as usize;
        let next_refs = self
            .refs
            .drop_front(refs_drop)
            .ok_or(FinalityError::InvalidTransition {
                reason: "refs front-drop out of range",
            })?
            .push_back(current_block)
            .compact_if_needed();

        Ok(Self {
            links: next_links,
            refs: next_refs,
            // Always zero on every non-genesis core (`finality_core.cpp:293`).
            genesis_timestamp: BlockSlot::ZERO,
        })
    }

    /// Packs `self` for `compute_base_digest()` matching Spring `finality_core::pack_for_digest`
    /// (`finality_core.hpp:200-211`): omits `active_policy_generation` and
    /// `pending_policy_generation` from every `BlockRef`.
    pub fn pack_for_digest(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.links.fc_encode(writer)?;
        let refs = self.refs.to_ref_vec();
        let len =
            u32::try_from(refs.len()).map_err(|_| CodecError::ArrayTooLarge { len: refs.len() })?;
        writer.write_varuint32(len);
        for r in refs {
            r.pack_for_digest(writer)?;
        }
        self.genesis_timestamp.fc_encode(writer)
    }

    /// Clean-room **`SB-05`** strong-QC branch-lockout predicate (`SPRING-FORK-BACKPORTS.md`).
    ///
    /// Returns `true` iff `self` carries a **strong** QC on a target block that is NOT an
    /// ancestor in `other_head`'s finality core (meaning finalizers locked on `self`'s QC
    /// cannot form a strong QC on a child built atop `other_head`).
    #[must_use]
    pub fn locks_out_branch_of(&self, other_head: &Self) -> bool {
        let claim = self.latest_qc_claim();
        if !claim.is_strong || self.is_genesis_core() {
            return false;
        }
        let Ok(qc_ref) = self.get_block_reference(claim.block_num) else {
            return false;
        };
        if qc_ref.block_num < other_head.last_final_block_num() {
            return false;
        }
        !other_head.extends(&qc_ref.block_id)
    }

    /// Exact **`SB-05`** branch-lockout check when `other_head`'s own `block_id` is also known.
    ///
    /// Handles the same-height edge case where `self`'s strong QC certifies `other_head` itself
    /// (`qc_ref.block_num == other_head.current_block_num() && qc_ref.block_id == *other_head_id`),
    /// in which case `other_head` is on the certified branch and is NOT locked out.
    #[must_use]
    pub fn locks_out_branch_of_head(&self, other_head_id: &Checksum256, other_head: &Self) -> bool {
        let claim = self.latest_qc_claim();
        if !claim.is_strong || self.is_genesis_core() {
            return false;
        }
        let Ok(qc_ref) = self.get_block_reference(claim.block_num) else {
            return false;
        };
        if qc_ref.block_num < other_head.last_final_block_num() {
            return false;
        }
        if qc_ref.block_num == other_head.current_block_num() {
            return qc_ref.block_id != *other_head_id;
        }
        !other_head.extends(&qc_ref.block_id)
    }
}

impl FcEncode for FinalityCore {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.links.fc_encode(writer)?;
        self.refs.fc_encode(writer)?;
        self.genesis_timestamp.fc_encode(writer)
    }
}

impl FcDecode for FinalityCore {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let links = Vec::<QcLink>::fc_decode(reader)?;
        let refs = Vec::<BlockRef>::fc_decode(reader)?;
        let genesis_timestamp = BlockSlot::fc_decode(reader)?;
        Self::from_parts(links, refs, genesis_timestamp).map_err(|_| CodecError::InvalidValue {
            reason: "decoded FinalityCore violated Spring finality_core invariants",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_block_id(num: u32, branch: u8) -> Checksum256 {
        let mut bytes = [branch; 32];
        bytes[0..4].copy_from_slice(&num.to_be_bytes());
        Checksum256(bytes)
    }

    fn make_ref(num: u32, slot: u32, branch: u8) -> BlockRef {
        BlockRef::new(
            make_block_id(num, branch),
            BlockSlot::new(slot),
            Checksum256([num as u8 ^ branch; 32]),
            1,
            0,
        )
    }

    #[test]
    fn two_chain_strong_and_weak_finality_progression() {
        let g_id = make_block_id(100, 0xA0);
        let g_slot = BlockSlot::new(1000);
        let c0 = FinalityCore::create_for_genesis_block(g_id, g_slot);
        assert!(c0.is_genesis_core());
        assert_eq!(c0.current_block_num(), 100);
        assert_eq!(c0.last_final_block_num(), 100);
        assert_eq!(c0.last_final_block_timestamp(), g_slot);
        assert_eq!(c0.latest_qc_block_timestamp(), g_slot);
        assert_eq!(c0.latest_qc_claim_timestamp(), BlockSlot::ZERO);
        assert_eq!(c0.latest_qc_claim_finality_digest(), Checksum256::ZERO);
        assert!(c0.is_genesis_block_num(100));

        // Block 101 builds on genesis 100, carrying weak claim on 100.
        let r100 = make_ref(100, 1000, 0xA0);
        let c1 = c0
            .next(
                r100.clone(),
                QcClaim {
                    block_num: 100,
                    is_strong: false,
                },
            )
            .expect("c1");
        assert!(!c1.is_genesis_core());
        assert_eq!(c1.genesis_timestamp(), BlockSlot::ZERO);
        assert_eq!(c1.current_block_num(), 101);
        assert_eq!(c1.last_final_block_num(), 100);
        assert!(c1.extends(&g_id));
        assert_eq!(
            c1.get_reversible_blocks_mroot().expect("mroot"),
            Checksum256::ZERO
        );

        // Block 102 claims weak QC on 101 -> LIB still 100.
        let r101 = make_ref(101, 1001, 0xA0);
        let c2 = c1
            .next(
                r101.clone(),
                QcClaim {
                    block_num: 101,
                    is_strong: false,
                },
            )
            .expect("c2");
        assert_eq!(c2.last_final_block_num(), 100);
        assert_ne!(
            c2.get_reversible_blocks_mroot().expect("mroot"),
            Checksum256::ZERO
        );

        // Block 103 claims STRONG QC on 102 (whose link points 102 -> 101 even though weak!)
        // Two-chain rule finalizes 101!
        let r102 = make_ref(102, 1002, 0xA0);
        let c3 = c2
            .next(
                r102.clone(),
                QcClaim {
                    block_num: 102,
                    is_strong: true,
                },
            )
            .expect("c3");
        assert_eq!(c3.current_block_num(), 103);
        assert_eq!(c3.last_final_block_num(), 101);
        assert_eq!(c3.last_final_block_timestamp(), BlockSlot::new(1001));
        assert_eq!(
            c3.latest_qc_claim(),
            QcClaim {
                block_num: 102,
                is_strong: true
            }
        );
        assert!(!c3.extends(&g_id)); // 100 is below LIB 101 now
        assert!(c3.extends(&r101.block_id));
        assert!(c3.extends(&r102.block_id));
    }

    #[test]
    fn pack_for_digest_omits_policy_generations() {
        let g = FinalityCore::create_for_genesis_block(make_block_id(10, 1), BlockSlot::new(50));
        let mut r10 = make_ref(10, 50, 1);
        r10.active_policy_generation = 7;
        r10.pending_policy_generation = 8;
        let c1 = g
            .next(
                r10,
                QcClaim {
                    block_num: 10,
                    is_strong: false,
                },
            )
            .expect("c1");

        let mut digest_writer = FcWriter::new();
        c1.pack_for_digest(&mut digest_writer)
            .expect("pack_for_digest");
        let full_bytes = c1.to_fc_bytes().expect("full fc_encode");
        // Full encoding has 2 extra u32s (8 bytes) per BlockRef.
        assert_eq!(digest_writer.into_bytes().len() + 8, full_bytes.len());
    }

    #[test]
    fn sb05_locks_out_competing_fork_branch() {
        let g_id = make_block_id(50, 0x01);
        let c50 = FinalityCore::create_for_genesis_block(g_id, BlockSlot::new(500));

        // Common parent block 51.
        let r50 = make_ref(50, 500, 0x01);
        let c51 = c50
            .next(
                r50,
                QcClaim {
                    block_num: 50,
                    is_strong: false,
                },
            )
            .expect("c51");

        // Fork A builds 52A -> 53A with Strong QC on 52A.
        let r51 = make_ref(51, 501, 0x01);
        let c52_a = c51
            .next(
                r51.clone(),
                QcClaim {
                    block_num: 51,
                    is_strong: true,
                },
            )
            .expect("c52_a");
        let r52_a = make_ref(52, 502, 0xAA);
        let c53_a = c52_a
            .next(
                r52_a.clone(),
                QcClaim {
                    block_num: 52,
                    is_strong: true,
                },
            )
            .expect("c53_a");

        // Fork B builds 52B -> 53B with only a weak QC on 51.
        let c52_b = c51
            .next(
                r51,
                QcClaim {
                    block_num: 51,
                    is_strong: false,
                },
            )
            .expect("c52_b");
        let r52_b = make_ref(52, 503, 0xBB);
        let c53_b = c52_b
            .next(
                r52_b.clone(),
                QcClaim {
                    block_num: 51,
                    is_strong: false,
                },
            )
            .expect("c53_b");

        // c53_a has Strong QC on 52A, which is NOT in c53_b's ancestry -> locks out B!
        assert!(c53_a.locks_out_branch_of(&c53_b));
        assert!(c53_a.locks_out_branch_of_head(&make_block_id(53, 0xBB), &c53_b));

        // c53_b only has a weak QC -> cannot lock out A!
        assert!(!c53_b.locks_out_branch_of(&c53_a));

        // c53_a does NOT lock out its own parent 52A (when head_id == 52A) or itself!
        assert!(!c53_a.locks_out_branch_of(&c53_a));
        assert!(!c53_a.locks_out_branch_of_head(&r52_a.block_id, &c52_a));
        // c53_a DOES lock out competing sibling 52B at the same height 52!
        assert!(c53_a.locks_out_branch_of_head(&r52_b.block_id, &c52_b));
    }

    #[test]
    fn stalled_fork_2000_blocks_structural_sharing_and_safe_drop() {
        // Simulates a 2,000-block stalled finality fork (LIB never advances):
        // every step shares all prior nodes via Arc with O(1) push and O(log N) lookup.
        let mut core =
            FinalityCore::create_for_genesis_block(make_block_id(1, 0x01), BlockSlot::new(10));
        let mut history = Vec::with_capacity(2001);
        history.push(core.clone());

        for i in 1u32..=2000 {
            let r = make_ref(i, 10 + i - 1, 0x01);
            core = core
                .next(
                    r,
                    QcClaim {
                        block_num: 1,
                        is_strong: false,
                    },
                )
                .expect("stalled advance");
            history.push(core.clone());
        }

        assert_eq!(core.current_block_num(), 2001);
        assert_eq!(core.last_final_block_num(), 1);
        assert_eq!(core.refs().len(), 2000);
        assert_eq!(core.refs().dead_prefix_len(), 0);
        assert_eq!(core.get_block_reference(1).expect("ref 1").block_num, 1);
        assert_eq!(
            core.get_block_reference(1234).expect("ref 1234").block_num,
            1234
        );
        assert_eq!(
            core.get_block_reference(2000).expect("ref 2000").block_num,
            2000
        );

        // Dropping all 2,001 cores must unwind iteratively without stack overflow.
        drop(history);
        drop(core);
    }

    #[test]
    fn steady_state_compaction_bounds_dead_prefix() {
        let mut core =
            FinalityCore::create_for_genesis_block(make_block_id(1, 0x01), BlockSlot::new(10));
        for i in 1u32..=300 {
            let r = make_ref(i, 10 + i - 1, 0x01);
            core = core
                .next(
                    r,
                    QcClaim {
                        block_num: i,
                        is_strong: true,
                    },
                )
                .expect("steady advance");
        }
        assert_eq!(core.current_block_num(), 301);
        assert!(core.refs().dead_prefix_len() <= 64);
        assert!(core.links().dead_prefix_len() <= 64);
        assert_eq!(core.last_final_block_num(), 299);
    }
}

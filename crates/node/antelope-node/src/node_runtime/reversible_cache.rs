//! Canonical P2P/HTTP read cache. The block log covers finalized misses. Above LIB,
//! ForkDbStore already owns the signed bytes until append completes (PRR-053/054).
//! Index those bytes weakly on overflow: no second payload, scratch I/O or disk quota.

use super::{
    ChainHeadInfo, Checksum256, ForkDbEntry, MAX_RECENT_BLOCK_CACHE_BYTES,
    MAX_REVERSIBLE_CACHE_BLOCKS,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Weak};

pub(super) enum PinnedBlock {
    Resident(Arc<[u8]>),
    Fork(Arc<ForkDbEntry>),
}

impl PinnedBlock {
    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Resident(raw) => raw,
            Self::Fork(entry) => &entry.raw_signed_block,
        }
    }
}

#[derive(Debug)]
pub(super) enum RawBlock {
    Resident(Arc<[u8]>),
    Borrowed {
        entry: Weak<ForkDbEntry>,
        len: usize,
    },
}

impl RawBlock {
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Resident(raw) => raw.len(),
            Self::Borrowed { .. } => 0,
        }
    }

    /// Upgrade under the same read guard that resolved the canonical ID.
    /// Copy afterward. A failed upgrade after LIB advancement falls back to the log.
    pub(super) fn pin(&self) -> Option<PinnedBlock> {
        match self {
            Self::Resident(raw) => Some(PinnedBlock::Resident(Arc::clone(raw))),
            Self::Borrowed { entry, .. } => entry.upgrade().map(PinnedBlock::Fork),
        }
    }

    #[cfg(test)]
    pub(super) fn resident(&self) -> &Arc<[u8]> {
        match self {
            Self::Resident(raw) => raw,
            Self::Borrowed { .. } => panic!("expected a resident block"),
        }
    }
}

#[derive(Debug)]
pub(super) struct ReversibleBlockCache {
    pub(super) head: ChainHeadInfo,
    pub(super) by_num: BTreeMap<u32, Checksum256>,
    pub(super) by_id: HashMap<Checksum256, RawBlock>,
    borrowed: BTreeSet<u32>,
    pub(super) borrowed_bytes: usize,
    retained_bytes: usize,
    byte_limit: usize,
}

impl ReversibleBlockCache {
    pub(super) fn new(head: ChainHeadInfo) -> Self {
        Self {
            head,
            by_num: BTreeMap::new(),
            by_id: HashMap::new(),
            borrowed: BTreeSet::new(),
            borrowed_bytes: 0,
            retained_bytes: 0,
            byte_limit: MAX_RECENT_BLOCK_CACHE_BYTES,
        }
    }

    pub(super) fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    pub(super) fn raw_by_num(&self, num: u32) -> Option<&RawBlock> {
        self.by_id.get(self.by_num.get(&num)?)
    }

    fn remove(&mut self, num: u32) {
        let id = self.by_num.remove(&num).expect("cached height");
        match self.by_id.remove(&id).expect("cached block ID") {
            RawBlock::Resident(raw) => {
                self.retained_bytes = self
                    .retained_bytes
                    .checked_sub(raw.len())
                    .unwrap_or_else(|| self.by_id.values().map(RawBlock::retained_bytes).sum());
            }
            RawBlock::Borrowed { len, .. } => {
                self.borrowed.remove(&num);
                self.borrowed_bytes = self.borrowed_bytes.saturating_sub(len);
            }
        }
    }

    // During a legacy fork switch the replacement index can be built directly from
    // the mandatory canonical entries without copying the entire reversible chain.
    pub(super) fn borrow_entry(&mut self, entry: &Arc<ForkDbEntry>) {
        let len = entry.raw_signed_block.len();
        self.borrowed.insert(entry.block_num);
        self.borrowed_bytes = self.borrowed_bytes.saturating_add(len);
        self.by_num.insert(entry.block_num, entry.block_id);
        self.by_id.insert(
            entry.block_id,
            RawBlock::Borrowed {
                entry: Arc::downgrade(entry),
                len,
            },
        );
    }

    pub(super) fn record(
        &mut self,
        head: ChainHeadInfo,
        raw: Arc<[u8]>,
        backing: Option<&Arc<ForkDbEntry>>,
    ) {
        let num = head.head_block_num;
        let lib = head.lib_block_num;
        let id = head.head_block_id;
        // Replace the complete suffix under the same lock as publication. Even if
        // the losing branch is still in fork_db it can no longer satisfy a lookup.
        while let Some((&last, _)) = self.by_num.last_key_value()
            && last >= num
        {
            self.remove(last);
        }
        while let Some(&first) = self.borrowed.first()
            && first <= lib
        {
            self.remove(first);
        }
        self.head = head;
        let mut free = self.byte_limit.saturating_sub(self.retained_bytes);
        if raw.len() > free && raw.len() <= self.byte_limit {
            for (_, old_id) in self.by_num.range(..=lib) {
                free = free.saturating_add(self.by_id[old_id].retained_bytes());
                if free >= raw.len() {
                    break;
                }
            }
        }
        let resident = raw.len() <= free;
        // Do not displace a hot finalized prefix for a block we cannot fit.
        while let Some((&first, _)) = self.by_num.first_key_value()
            && first <= lib
            && (self.by_num.len() >= MAX_REVERSIBLE_CACHE_BLOCKS
                || (resident && raw.len() > self.byte_limit.saturating_sub(self.retained_bytes)))
        {
            self.remove(first);
        }
        if resident {
            self.retained_bytes = self.retained_bytes.saturating_add(raw.len());
            self.by_num.insert(num, id);
            self.by_id.insert(id, RawBlock::Resident(raw));
        } else if num > lib
            && let Some(entry) = backing.filter(|e| e.block_id == id && e.block_num == num)
        {
            self.borrow_entry(entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_runtime::{BlockLog, BlockProvider, ForkDbStore, RuntimeBlockProvider};
    use crate::p2p_server::make_block_id as id;

    fn head(num: u32, lib: u32) -> ChainHeadInfo {
        ChainHeadInfo {
            head_block_num: num,
            head_block_id: id(num),
            lib_block_num: lib,
            lib_block_id: id(lib),
        }
    }

    fn provider(limit: usize) -> (tempfile::TempDir, RuntimeBlockProvider, ForkDbStore) {
        let dir = tempfile::tempdir().unwrap();
        let log = BlockLog::open(dir.path().join("blocks")).unwrap();
        let forks = ForkDbStore::open(dir.path().join("fork_db.dat")).unwrap();
        let provider = RuntimeBlockProvider::new_with_light_cache_capacity(
            Checksum256::ZERO,
            log,
            head(0, 0),
            None,
            1,
        );
        provider.cache.write().unwrap().byte_limit = limit;
        (dir, provider, forks)
    }

    fn record(
        provider: &RuntimeBlockProvider,
        forks: &mut ForkDbStore,
        head: ChainHeadInfo,
        raw: &[u8],
    ) {
        forks
            .insert(ForkDbEntry {
                block_num: head.head_block_num,
                block_id: head.head_block_id,
                previous_id: id(head.head_block_num - 1),
                raw_signed_block: raw.to_vec(),
            })
            .unwrap();
        provider.record_applied_block(
            head,
            Arc::from(raw),
            forks.shared_entry(&head.head_block_id),
        );
    }

    #[test]
    fn four_eight_mib_blocks_fit_then_one_byte_borrows_without_scratch() {
        let (dir, provider, mut forks) = provider(MAX_RECENT_BLOCK_CACHE_BYTES);
        for n in 1..=4 {
            provider.record_applied_block(
                head(n, 0),
                vec![n as u8; crate::p2p::DEFAULT_MAX_FRAME_BYTES].into(),
                None,
            );
        }
        let before = std::fs::read_dir(dir.path()).unwrap().count();
        record(&provider, &mut forks, head(5, 0), &[5]);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), before);
        assert_eq!(
            provider.cache.read().unwrap().retained_bytes(),
            MAX_RECENT_BLOCK_CACHE_BYTES
        );
        assert_eq!(provider.cache.read().unwrap().borrowed_bytes, 1);
        assert_eq!(Arc::strong_count(forks.shared_entry(&id(5)).unwrap()), 1);
        assert_eq!(provider.get_raw_block_by_num(5), Some(vec![5]));
        assert_eq!(provider.get_raw_block_by_id(&id(5)), Some(vec![5]));
    }

    #[test]
    fn borrowed_reads_cross_lib_without_a_gap() {
        let (_dir, provider, mut forks) = provider(1);
        record(&provider, &mut forks, head(1, 0), &[1, 2]);
        std::thread::scope(|scope| {
            let (done, phase) = std::sync::mpsc::sync_channel(0);
            let provider = &provider;
            scope.spawn(move || {
                for _ in 0..4 {
                    for _ in 0..16 {
                        assert_eq!(provider.get_raw_block_by_num(1), Some(vec![1, 2]));
                        assert_eq!(provider.get_raw_block_by_id(&id(1)), Some(vec![1, 2]));
                    }
                    done.send(()).unwrap();
                }
            });
            phase.recv().unwrap();
            provider
                .append_finalized_to_log_with_sync(1, id(1), &[1, 2], false)
                .unwrap();
            phase.recv().unwrap();
            assert_eq!(forks.prune_irreversible(1), 1);
            phase.recv().unwrap();
            record(provider, &mut forks, head(2, 1), &[3]);
            phase.recv().unwrap();
        });
        assert_eq!(provider.cache.read().unwrap().borrowed_bytes, 0);
        assert_eq!(provider.get_raw_block_by_num(1), Some(vec![1, 2]));
    }

    #[test]
    fn rewind_drops_borrowed_suffix_even_with_live_losing_entries() {
        let (_dir, provider, mut forks) = provider(4);
        record(&provider, &mut forks, head(1, 0), &[1]);
        provider
            .append_finalized_to_log_with_sync(1, id(1), &[1], false)
            .unwrap();
        record(&provider, &mut forks, head(2, 1), &[2; 5]);
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 1);
        record(&provider, &mut forks, head(3, 1), &[3; 3]);
        record(&provider, &mut forks, head(4, 1), &[4]);
        // #4 fits by evicting the logged byte at #1. #5 must borrow.
        assert_eq!(provider.get_raw_block_by_num(1), Some(vec![1]));
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 4);
        record(&provider, &mut forks, head(5, 1), &[5]);
        assert_eq!(provider.cache.read().unwrap().borrowed_bytes, 6);
        let new_id = Checksum256::from_bytes([0x77; 32]);
        let new_head = ChainHeadInfo {
            head_block_id: new_id,
            ..head(2, 1)
        };
        record(&provider, &mut forks, new_head, &[9; 5]);
        assert!(forks.get_by_id(&id(2)).is_some());
        assert_eq!(provider.get_raw_block_by_num(2), Some(vec![9; 5]));
        assert_eq!(provider.get_raw_block_by_id(&id(2)), None);
        assert_eq!(provider.get_raw_block_by_num(3), None);
        assert_eq!(provider.get_raw_block_by_id(&id(4)), None);
        assert_eq!(provider.get_raw_block_by_id(&id(5)), None);
        assert_eq!(provider.cache.read().unwrap().borrowed_bytes, 5);
        record(&provider, &mut forks, new_head, &[7, 7]);
        assert_eq!(provider.cache.read().unwrap().borrowed_bytes, 0);
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 2);
        assert_eq!(provider.get_raw_block_by_num(1), Some(vec![1]));
    }
}

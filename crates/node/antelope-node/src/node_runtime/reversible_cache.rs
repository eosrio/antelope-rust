//! Canonical P2P/HTTP read cache. The block log covers finalized misses, but a reversible
//! block must stay readable even if a finality stall outlasts both cache budgets (PRR-053).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{self, Read, Write};
use std::sync::{Arc, PoisonError, RwLock};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempPath};

use super::{
    ChainHeadInfo, Checksum256, MAX_RECENT_BLOCK_CACHE_BYTES, MAX_REVERSIBLE_CACHE_BLOCKS,
};

/// Only a path (not an open handle) survives a spill. A reader pins this exact file across
/// replacement or finalization; the last reference unlinks it. This is scratch, not a WAL.
#[derive(Debug)]
pub(super) struct Spill {
    path: TempPath,
    len: usize,
    digest: [u8; 32],
}

impl Spill {
    fn write(raw: &[u8]) -> io::Result<Self> {
        let mut file = NamedTempFile::new()?;
        file.write_all(raw)?;
        Ok(Self {
            path: file.into_temp_path(),
            len: raw.len(),
            digest: Sha256::digest(raw).into(),
        })
    }

    fn read(&self) -> io::Result<Vec<u8>> {
        // Reopening a temporary path must never serve substituted or truncated bytes.
        let mut raw = Vec::with_capacity(self.len + 1);
        File::open(&self.path)?
            .take(self.len as u64 + 1)
            .read_to_end(&mut raw)?;
        if raw.len() != self.len || Sha256::digest(&raw)[..] != self.digest {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt reversible block spill",
            ));
        }
        Ok(raw)
    }
}

#[derive(Clone, Debug)]
pub(super) enum RawBlock {
    Resident(Arc<[u8]>),
    Spilled(Arc<Spill>),
}

impl RawBlock {
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Resident(raw) => raw.len(),
            Self::Spilled(_) => 0,
        }
    }

    /// Called after releasing the cache lock. BlockProvider can only signal a miss on error.
    pub(super) fn read(&self) -> Option<Vec<u8>> {
        match self {
            Self::Resident(raw) => Some(raw.to_vec()),
            Self::Spilled(spill) => match spill.read() {
                Ok(raw) => Some(raw),
                Err(error) => {
                    tracing::error!(%error, path = %spill.path.display(), "cannot read reversible block spill");
                    None
                }
            },
        }
    }

    #[cfg(test)]
    pub(super) fn resident(&self) -> &Arc<[u8]> {
        match self {
            Self::Resident(raw) => raw,
            Self::Spilled(_) => panic!("expected a resident block"),
        }
    }
}

#[derive(Debug)]
pub(super) struct ReversibleBlockCache {
    pub(super) head: ChainHeadInfo,
    pub(super) by_num: BTreeMap<u32, Checksum256>,
    pub(super) by_id: HashMap<Checksum256, RawBlock>,
    // Sparse: finalization must reclaim spills even when neither budget is under pressure.
    spilled: BTreeSet<u32>,
    retained_bytes: usize,
    byte_limit: usize,
}

impl ReversibleBlockCache {
    pub(super) fn new(head: ChainHeadInfo) -> Self {
        Self {
            head,
            by_num: BTreeMap::new(),
            by_id: HashMap::new(),
            spilled: BTreeSet::new(),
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

    /// Plan before mutating: a failed spill must leave the previous branch fully readable.
    /// A linear append with room needs no tree walk. Under pressure consider only entries
    /// we can remove (logged prefix and replaced suffix), never the entire stalled chain.
    fn fits(&self, num: u32, lib: u32, len: usize) -> bool {
        if len > self.byte_limit {
            return false;
        }
        let mut free = self.byte_limit - self.retained_bytes;
        if len <= free || num <= lib {
            return true;
        }
        for (_, id) in self.by_num.range(..=lib).chain(self.by_num.range(num..)) {
            free += self.by_id[id].retained_bytes();
            if len <= free {
                return true;
            }
        }
        false
    }

    fn remove(&mut self, num: u32, retired: &mut Vec<Arc<Spill>>) {
        let id = self.by_num.remove(&num).expect("cached height");
        match self.by_id.remove(&id).expect("cached block ID") {
            RawBlock::Resident(raw) => self.retained_bytes -= raw.len(),
            RawBlock::Spilled(spill) => {
                self.spilled.remove(&num);
                retired.push(spill);
            }
        }
    }

    pub(super) fn record(
        cache: &RwLock<Self>,
        num: u32,
        id: Checksum256,
        raw: Arc<[u8]>,
        head: ChainHeadInfo,
    ) -> Result<()> {
        Self::record_with_spill(cache, num, id, raw, head, Spill::write)
    }

    fn record_with_spill(
        cache: &RwLock<Self>,
        num: u32,
        id: Checksum256,
        raw: Arc<[u8]>,
        head: ChainHeadInfo,
        spill: impl FnOnce(&[u8]) -> io::Result<Spill>,
    ) -> Result<()> {
        let lib = head.lib_block_num;
        let len = raw.len();
        let mut retired = Vec::new();
        let mut guard = cache.write().unwrap_or_else(PoisonError::into_inner);
        let payload = if guard.fits(num, lib, len) {
            Some(RawBlock::Resident(raw))
        } else if num <= lib {
            // A finalized block larger than the entire budget is already in the log.
            None
        } else {
            // The chain writer is the sole mutator. Readers can keep using the old head
            // while we spill this incoming block instead of copying out older payloads.
            drop(guard);
            let file =
                spill(&raw).with_context(|| format!("cannot spill reversible block #{num}"))?;
            guard = cache.write().unwrap_or_else(PoisonError::into_inner);
            Some(RawBlock::Spilled(Arc::new(file)))
        };

        while let Some((&last, _)) = guard.by_num.last_key_value()
            && last >= num
        {
            guard.remove(last, &mut retired);
        }
        while let Some(&first) = guard.spilled.first()
            && first <= lib
        {
            guard.remove(first, &mut retired);
        }
        // Trim the oldest logged blocks first. A single oversize payload cannot use RAM
        // even in an empty cache, so it should not displace the whole resident window.
        let added = usize::from(payload.is_some());
        while let Some((&first, _)) = guard.by_num.first_key_value()
            && first <= lib
            && (guard.by_num.len() + added > MAX_REVERSIBLE_CACHE_BLOCKS
                || (len <= guard.byte_limit && len > guard.byte_limit - guard.retained_bytes))
        {
            guard.remove(first, &mut retired);
        }
        if let Some(payload) = payload {
            if matches!(payload, RawBlock::Spilled(_)) {
                guard.spilled.insert(num);
            }
            guard.retained_bytes += payload.retained_bytes();
            guard.by_num.insert(num, id);
            guard.by_id.insert(id, payload);
        }
        guard.head = head;
        drop(guard);
        drop(retired);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node_runtime::{BlockLog, BlockProvider, RuntimeBlockProvider};
    use crate::p2p_server::make_block_id as id;

    fn head(num: u32, lib: u32) -> ChainHeadInfo {
        ChainHeadInfo {
            head_block_num: num,
            head_block_id: id(num),
            lib_block_num: lib,
            lib_block_id: id(lib),
        }
    }

    fn provider(limit: usize) -> (tempfile::TempDir, RuntimeBlockProvider) {
        let dir = tempfile::tempdir().unwrap();
        let log = BlockLog::open(dir.path().join("blocks")).unwrap();
        let provider = RuntimeBlockProvider::new_with_light_cache_capacity(
            Checksum256::ZERO,
            log,
            head(0, 0),
            None,
            1,
        );
        provider.cache.write().unwrap().byte_limit = limit;
        (dir, provider)
    }

    fn record(provider: &RuntimeBlockProvider, num: u32, lib: u32, raw: &[u8]) {
        provider
            .record_applied_block(num, id(num), Arc::from(raw), head(num, lib))
            .unwrap();
    }

    fn spilled(provider: &RuntimeBlockProvider, num: u32) -> Arc<Spill> {
        let cache = provider.cache.read().unwrap();
        let Some(RawBlock::Spilled(file)) = cache.raw_by_num(num) else {
            panic!("expected spill for #{num}");
        };
        Arc::clone(file)
    }

    #[test]
    fn four_eight_mib_blocks_fit_then_one_byte_overflows() {
        let (_dir, provider) = provider(MAX_RECENT_BLOCK_CACHE_BYTES);
        for n in 1..=4 {
            let raw: Arc<[u8]> = vec![n as u8; 8 * 1024 * 1024].into();
            provider
                .record_applied_block(n, id(n), raw, head(n, 0))
                .unwrap();
        }
        record(&provider, 5, 0, &[5]);
        assert_eq!(
            provider.cache.read().unwrap().retained_bytes(),
            32 * 1024 * 1024
        );
        assert_eq!(provider.get_raw_block_by_num(5), Some(vec![5]));
        assert_eq!(provider.get_raw_block_by_id(&id(5)), Some(vec![5]));
        assert_eq!(provider.block_id_for_num(5), Some(id(5)));
        let path = spilled(&provider, 5).path.to_path_buf();
        drop(provider);
        assert!(!path.exists());
    }

    #[test]
    fn logged_prefix_is_evicted_before_spilling_and_finalized_spills_fall_back_to_log() {
        let (_dir, provider) = provider(4);
        record(&provider, 1, 0, &[1, 1, 1]);
        provider
            .append_finalized_to_log_with_sync(1, id(1), &[1, 1, 1], false)
            .unwrap();
        record(&provider, 2, 1, &[2, 2, 2, 2]);
        assert!(!provider.cache.read().unwrap().by_id.contains_key(&id(1)));
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 4);
        assert_eq!(provider.get_raw_block_by_num(1), Some(vec![1; 3]));
        record(&provider, 3, 1, &[3; 5]);
        let path = spilled(&provider, 3).path.to_path_buf();
        assert_eq!(provider.get_raw_block_by_id(&id(3)), Some(vec![3; 5]));
        provider
            .append_finalized_to_log_with_sync(2, id(2), &[2; 4], false)
            .unwrap();
        provider
            .append_finalized_to_log_with_sync(3, id(3), &[3; 5], false)
            .unwrap();
        record(&provider, 4, 3, &[4, 4]);
        assert!(!path.exists());
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 2);
        assert_eq!(provider.get_raw_block_by_num(3), Some(vec![3; 5]));
        assert_eq!(provider.get_raw_block_by_id(&id(3)), Some(vec![3; 5]));
    }

    #[test]
    fn rewind_reclaims_resident_suffix_and_pins_only_the_readers_old_spill() {
        let (_dir, provider) = provider(4);
        record(&provider, 1, 0, &[1]);
        record(&provider, 2, 0, &[2; 5]);
        record(&provider, 3, 0, &[3; 3]);
        record(&provider, 4, 0, &[4]);
        let pinned = spilled(&provider, 2);
        let old_path = pinned.path.to_path_buf();
        let orphan = spilled(&provider, 4).path.to_path_buf();
        let new_id = Checksum256::from_bytes([0x77; 32]);
        let new_head = ChainHeadInfo {
            head_block_id: new_id,
            ..head(2, 0)
        };
        provider
            .record_applied_block(2, new_id, Arc::from(&[9; 5][..]), new_head)
            .unwrap();
        let replacement = spilled(&provider, 2).path.to_path_buf();
        assert_ne!(old_path, replacement);
        assert_eq!(pinned.read().unwrap(), vec![2; 5]);
        assert_eq!(provider.get_raw_block_by_num(2), Some(vec![9; 5]));
        assert_eq!(provider.get_raw_block_by_id(&new_id), Some(vec![9; 5]));
        assert_eq!(provider.get_raw_block_by_id(&id(2)), None);
        assert_eq!(provider.get_raw_block_by_num(3), None);
        assert_eq!(provider.get_raw_block_by_id(&id(4)), None);
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 1);
        assert!(!orphan.exists());
        drop(pinned);
        assert!(!old_path.exists());
        provider
            .record_applied_block(2, new_id, Arc::from(&[7, 7][..]), new_head)
            .unwrap();
        assert!(!replacement.exists());
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 3);
        assert_eq!(provider.get_raw_block_by_id(&new_id), Some(vec![7, 7]));
    }

    #[test]
    fn failed_spill_does_not_publish_a_partial_rewind() {
        let (_dir, provider) = provider(2);
        record(&provider, 1, 0, &[1]);
        record(&provider, 2, 0, &[2]);
        let result = ReversibleBlockCache::record_with_spill(
            &provider.cache,
            1,
            id(1),
            Arc::from(&[9; 3][..]),
            head(1, 0),
            |_| {
                assert!(
                    provider.cache.try_read().is_ok(),
                    "spill I/O must not hold the cache lock"
                );
                Err(io::Error::other("out of scratch space"))
            },
        );
        assert!(result.unwrap_err().is::<io::Error>());
        assert_eq!(provider.head_info().head_block_num, 2);
        assert_eq!(provider.get_raw_block_by_num(1), Some(vec![1]));
        assert_eq!(provider.get_raw_block_by_id(&id(2)), Some(vec![2]));
        assert_eq!(provider.cache.read().unwrap().retained_bytes(), 2);
    }

    #[test]
    fn substituted_spill_is_not_served() {
        let (_dir, provider) = provider(1);
        record(&provider, 1, 0, &[1, 2]);
        std::fs::write(&spilled(&provider, 1).path, [3, 4]).unwrap();
        assert_eq!(provider.get_raw_block_by_id(&id(1)), None);
        assert_eq!(provider.get_raw_block_by_num(1), None);
    }
}

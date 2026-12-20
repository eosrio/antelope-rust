//! Independent retention for bootstrap checkpoints and action proofs. Only the
//! ends of a canonical run can change. A policy shared across consecutive records
//! is charged on entry and released when its last cached reference leaves.

use super::*;

pub(super) trait Record {
    fn id(&self) -> Checksum256;
    fn charge(&self, neighbor: Option<&Self>) -> usize;
}

impl Record for CompactBootstrapRecord {
    fn id(&self) -> Checksum256 {
        self.block_id
    }

    fn charge(&self, neighbor: Option<&Self>) -> usize {
        self.own_bytes() + self.shared_bytes(neighbor)
    }
}

impl CachedActionDetail {
    // Include the boxed slice element itself, not just its two byte strings.
    // auth_sequence is a BTreeMap: reserve a leaf per singleton and a
    // conservative allowance per additional (name, sequence) entry.
    pub(super) fn detail_bytes(
        action: &Action,
        result_bytes: usize,
        receipt: &ActionReceipt,
    ) -> usize {
        let auth = receipt.auth_sequence.len();
        size_of::<Self>()
            + action.data.len()
            + result_bytes
            + std::mem::size_of_val(action.authorization.as_slice())
            + if auth == 0 { 0 } else { 192 + 64 * auth }
    }
}

impl BlockActionProofRecord {
    // Reserve the digests and tree first, before copying any optional details.
    pub(super) fn base_bytes(digest_capacity: usize, tree_capacity: usize) -> usize {
        size_of::<Self>() + (digest_capacity + tree_capacity) * size_of::<Checksum256>()
    }
}

impl Record for BlockActionProofRecord {
    fn id(&self) -> Checksum256 {
        self.block_id
    }

    fn charge(&self, _: Option<&Self>) -> usize {
        Self::base_bytes(
            self.action_receipt_digests.capacity(),
            self.pre_validation_tree.trees.capacity(),
        ) + self.action_details.bytes
    }
}

#[derive(Debug)]
pub(super) struct Window<T> {
    pub(super) entries: BTreeMap<u32, Arc<T>>,
    pub(super) ids: HashMap<Checksum256, u32>,
    pub(super) bytes: usize,
    max_blocks: u32,
    max_bytes: usize,
}

impl<T: Record> Window<T> {
    pub(super) fn new(max_blocks: usize, max_bytes: usize) -> Self {
        let clamped_blocks = max_blocks.min(MAX_LIGHT_PROOF_CACHE_BLOCKS) as u32;
        Self {
            entries: BTreeMap::new(),
            ids: HashMap::new(),
            bytes: 0,
            max_blocks: clamped_blocks,
            max_bytes: if clamped_blocks == 0 { 0 } else { max_bytes },
        }
    }

    fn release(&mut self, charge: usize) {
        self.bytes = self.bytes.checked_sub(charge).unwrap_or_else(|| {
            let mut prior = None;
            self.entries.values().fold(0usize, |total, entry| {
                let bytes = entry.charge(prior);
                prior = Some(entry.as_ref());
                total.saturating_add(bytes)
            })
        });
    }

    pub(super) fn rewind(&mut self, height: u32) {
        while self
            .entries
            .last_key_value()
            .is_some_and(|(&n, _)| n >= height)
        {
            let (_, stale) = self.entries.pop_last().unwrap();
            self.ids.remove(&stale.id());
            self.release(stale.charge(self.latest()));
        }
    }

    pub(super) fn latest(&self) -> Option<&T> {
        self.entries
            .last_key_value()
            .map(|(_, record)| record.as_ref())
    }

    /// Append after rewind, never retaining an oversized record. Removing an
    /// entry from the front releases only the parts not shared with its successor.
    pub(super) fn append(&mut self, height: u32, record: T) {
        if self.max_blocks == 0 {
            return;
        }
        debug_assert!(
            self.entries
                .last_key_value()
                .is_none_or(|(&n, _)| n < height)
        );
        let charge = record.charge(self.latest());
        if charge <= self.max_bytes {
            self.bytes = self.bytes.saturating_add(charge);
            self.ids.insert(record.id(), height);
            self.entries.insert(height, Arc::new(record));
        }
        while let Some((&first, _)) = self.entries.first_key_value() {
            if self.bytes <= self.max_bytes && height - first < self.max_blocks {
                break;
            }
            let (_, oldest) = self.entries.pop_first().unwrap();
            self.ids.remove(&oldest.id());
            self.release(
                oldest.charge(
                    self.entries
                        .first_key_value()
                        .map(|(_, next)| next.as_ref()),
                ),
            );
        }
    }
}

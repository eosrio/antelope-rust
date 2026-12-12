//! Spring legacy DPoS confirmation tracking (`block_header_state_legacy::next`).

use std::collections::BTreeMap;

use antelope_primitives::{Name, ProducerAuthoritySchedule};
use thiserror::Error;

// Spring config.hpp: the 125-producer legacy limit fits a 2/3+1 threshold in one byte.
pub(super) const MAX_LEGACY_PRODUCERS: usize = 125;
pub(super) const MAX_TRACKED_CONFIRMATIONS: usize = 1024;

/// The two DPoS irreversibility stages and the previous votes that determine them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LegacyDposConfirmations {
    pub(super) confirm_count: Vec<u8>,
    pub(super) dpos_proposed_irreversible_blocknum: u32,
    pub(super) dpos_irreversible_blocknum: u32,
    pub(super) producer_to_last_produced: BTreeMap<Name, u32>,
    pub(super) producer_to_last_implied_irb: BTreeMap<Name, u32>,
}

/// A legacy confirmation range or its parent state was invalid.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfirmationError {
    #[error(
        "producer {producer} already produced block {last_produced} in the confirmation range of block {block_num}"
    )]
    DoubleConfirm {
        producer: Name,
        last_produced: u32,
        block_num: u32,
    },
    #[error("invalid active legacy producer count {0}")]
    InvalidProducerCount(usize),
    #[error("invalid legacy confirmation history")]
    InvalidHistory,
}

impl LegacyDposConfirmations {
    /// Latest block with sufficient first-stage confirmations.
    pub fn proposed_irreversible_block_num(&self) -> u32 {
        self.dpos_proposed_irreversible_blocknum
    }

    /// Last irreversible block computed from the producers' implied votes.
    pub fn last_irreversible_block_num(&self) -> u32 {
        self.dpos_irreversible_blocknum
    }

    /// Computes the candidate state and whether the pending schedule becomes active.
    /// The producer and schedule size both come from the parent active schedule.
    pub(super) fn advance(
        &self,
        block_num: u32,
        producer: Name,
        confirmed: u16,
        active_producer_count: usize,
        pending_schedule: Option<(u32, &ProducerAuthoritySchedule)>,
    ) -> Result<(Self, bool), ConfirmationError> {
        if !(1..=MAX_LEGACY_PRODUCERS).contains(&active_producer_count) {
            return Err(ConfirmationError::InvalidProducerCount(
                active_producer_count,
            ));
        }
        // Spring compares using unsigned block_num_type arithmetic.
        if let Some(&last_produced) = self.producer_to_last_produced.get(&producer)
            && last_produced >= block_num.wrapping_sub(u32::from(confirmed))
        {
            return Err(ConfirmationError::DoubleConfirm {
                producer,
                last_produced,
                block_num,
            });
        }
        let mut next = self.clone();
        if next.confirm_count.len() > MAX_TRACKED_CONFIRMATIONS {
            return Err(ConfirmationError::InvalidHistory);
        }
        if next.confirm_count.len() == MAX_TRACKED_CONFIRMATIONS {
            next.confirm_count.remove(0);
        }
        let required = (active_producer_count * 2 / 3 + 1) as u8;
        next.confirm_count.push(required);

        // The signer confirms this block and up to `confirmed` parents, newest first.
        let len = next.confirm_count.len();
        for (offset, count) in next
            .confirm_count
            .iter_mut()
            .rev()
            .take(usize::from(confirmed) + 1)
            .enumerate()
        {
            *count = count
                .checked_sub(1)
                .ok_or(ConfirmationError::InvalidHistory)?;
            if *count == 0 {
                next.dpos_proposed_irreversible_blocknum = block_num
                    .checked_sub(offset as u32)
                    .ok_or(ConfirmationError::InvalidHistory)?;
                next.confirm_count.drain(..len - offset);
                break;
            }
        }

        // The second stage uses the parent's proposed LIB, even if this block advanced it.
        next.dpos_irreversible_blocknum = self.implied_lib(producer);
        let promoted = pending_schedule.filter(|(lib_num, schedule)| {
            !schedule.producers.is_empty() && next.dpos_irreversible_blocknum >= *lib_num
        });
        if let Some((_, schedule)) = promoted {
            next.producer_to_last_produced.clear();
            next.producer_to_last_implied_irb.clear();
            for entry in &schedule.producers {
                let name = entry.producer_name;
                let produced = self
                    .producer_to_last_produced
                    .get(&name)
                    .copied()
                    .unwrap_or(next.dpos_irreversible_blocknum);
                let implied = if name == producer {
                    self.dpos_proposed_irreversible_blocknum
                } else {
                    self.producer_to_last_implied_irb
                        .get(&name)
                        .copied()
                        .unwrap_or(next.dpos_irreversible_blocknum)
                };
                next.producer_to_last_produced.insert(name, produced);
                next.producer_to_last_implied_irb.insert(name, implied);
            }
        } else {
            next.producer_to_last_implied_irb
                .insert(producer, self.dpos_proposed_irreversible_blocknum);
        }
        // A signer leaving on this promotion stays in last_produced only.
        next.producer_to_last_produced.insert(producer, block_num);
        Ok((next, promoted.is_some()))
    }

    fn implied_lib(&self, producer: Name) -> u32 {
        let mut votes: Vec<_> = self
            .producer_to_last_implied_irb
            .iter()
            .map(|(&name, &height)| {
                if name == producer {
                    self.dpos_proposed_irreversible_blocknum
                } else {
                    height
                }
            })
            .collect();
        if votes.is_empty() {
            return 0;
        }
        let rank = (votes.len() - 1) / 3;
        *votes.select_nth_unstable(rank).1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{BlockSigningAuthority, BlockSigningAuthorityV0, ProducerAuthority};

    const A: Name = Name(1);
    const B: Name = Name(2);
    const C: Name = Name(3);
    const D: Name = Name(4);

    fn schedule(names: &[Name]) -> ProducerAuthoritySchedule {
        ProducerAuthoritySchedule {
            version: 2,
            producers: names
                .iter()
                .map(|&producer_name| ProducerAuthority {
                    producer_name,
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: 1,
                        keys: vec![],
                    }),
                })
                .collect(),
        }
    }

    #[test]
    fn three_producers_propose_then_imply_irreversibility() {
        let mut state = LegacyDposConfirmations::default();
        let steps = [
            (101, A, 0, 0, 0),
            (102, B, 1, 0, 0),
            (103, C, 2, 101, 0),
            (104, A, 2, 102, 0),
            (105, B, 2, 103, 0),
            (106, C, 2, 104, 101),
        ];
        for (height, signer, confirmed, proposed, lib) in steps {
            let (next, promoted) = state.advance(height, signer, confirmed, 3, None).unwrap();
            assert!(!promoted);
            assert_eq!(next.proposed_irreversible_block_num(), proposed);
            assert_eq!(next.last_irreversible_block_num(), lib);
            assert_eq!(
                next.producer_to_last_implied_irb[&signer],
                state.proposed_irreversible_block_num()
            );
            state = next;
        }
        assert_eq!(state.confirm_count, [1, 2]);
    }

    #[test]
    fn rank_replaces_only_the_signers_existing_vote() {
        let state = LegacyDposConfirmations {
            dpos_proposed_irreversible_blocknum: 10,
            producer_to_last_implied_irb: BTreeMap::from([(A, 1), (B, 8), (C, 11), (D, 12)]),
            ..Default::default()
        };
        assert_eq!(state.implied_lib(A), 10);
        assert_eq!(state.implied_lib(Name(5)), 8);
        assert_eq!(LegacyDposConfirmations::default().implied_lib(A), 0);
    }

    #[test]
    fn double_confirmation_boundary_is_strict_and_rejection_is_atomic() {
        let state = LegacyDposConfirmations {
            producer_to_last_produced: BTreeMap::from([(A, 98)]),
            ..Default::default()
        };
        let original = state.clone();
        assert_eq!(
            state.advance(100, A, 2, 3, None),
            Err(ConfirmationError::DoubleConfirm {
                producer: A,
                last_produced: 98,
                block_num: 100
            })
        );
        assert_eq!(state, original);
        assert!(state.advance(100, A, 1, 3, None).is_ok());
    }

    #[test]
    fn history_drops_oldest_at_cap_and_prunes_through_newest_threshold() {
        let mut state = LegacyDposConfirmations {
            confirm_count: vec![3; MAX_TRACKED_CONFIRMATIONS],
            ..Default::default()
        };
        state.confirm_count[0] = 1;
        state.confirm_count[1] = 2;
        let (next, _) = state.advance(2000, A, 0, 3, None).unwrap();
        assert_eq!(next.confirm_count.len(), MAX_TRACKED_CONFIRMATIONS);
        assert_eq!(next.confirm_count[0], 2);
        assert_eq!(next.confirm_count.last(), Some(&2));
        assert_eq!(next.proposed_irreversible_block_num(), 0);

        state.confirm_count = vec![1, 1, 3];
        let (next, _) = state.advance(2000, A, 3, 3, None).unwrap();
        assert_eq!(next.confirm_count, [2, 2]);
        assert_eq!(next.proposed_irreversible_block_num(), 1998);

        let (next, _) = LegacyDposConfirmations::default()
            .advance(2, A, 0, 1, None)
            .unwrap();
        assert!(next.confirm_count.is_empty());
        assert_eq!(next.proposed_irreversible_block_num(), 2);
        assert_eq!(next.last_irreversible_block_num(), 0);
    }

    #[test]
    fn rotation_rebuilds_maps_at_second_stage_lib_and_keeps_outgoing_signer_history() {
        let state = LegacyDposConfirmations {
            dpos_proposed_irreversible_blocknum: 11,
            dpos_irreversible_blocknum: 6,
            producer_to_last_produced: BTreeMap::from([(A, 12), (B, 13), (C, 14)]),
            producer_to_last_implied_irb: BTreeMap::from([(A, 9), (B, 8), (C, 7)]),
            ..Default::default()
        };
        let pending = schedule(&[C, D]);
        let (before, promoted) = state.advance(15, A, 0, 3, Some((8, &pending))).unwrap();
        assert!(!promoted);
        assert_eq!(
            before.producer_to_last_implied_irb,
            BTreeMap::from([(A, 11), (B, 8), (C, 7)])
        );

        let (after, promoted) = state.advance(15, A, 0, 3, Some((7, &pending))).unwrap();
        assert!(promoted);
        assert_eq!(after.last_irreversible_block_num(), 7);
        assert_eq!(after.confirm_count, [2]); // Signed under the three-member parent schedule.
        assert_eq!(
            after.producer_to_last_produced,
            BTreeMap::from([(A, 15), (C, 14), (D, 7)])
        );
        assert_eq!(
            after.producer_to_last_implied_irb,
            BTreeMap::from([(C, 7), (D, 7)])
        );

        let pending = schedule(&[A, D]);
        let (after, _) = state.advance(15, A, 0, 3, Some((7, &pending))).unwrap();
        assert_eq!(
            after.producer_to_last_implied_irb,
            BTreeMap::from([(A, 11), (D, 7)])
        );
        let empty = ProducerAuthoritySchedule::default();
        assert!(!state.advance(15, A, 0, 3, Some((0, &empty))).unwrap().1);
    }
}

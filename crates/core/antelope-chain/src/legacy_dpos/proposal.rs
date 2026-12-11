//! Execution-backed schedule promotion at the start of a legacy block
//! (Spring `controller.cpp:3334-3361,3940-3949`).

use antelope_primitives::{BlockSigningAuthority, ProducerAuthoritySchedule};
use thiserror::Error;

/// The proposal recorded in the parent fork's execution state before the next block starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LegacyScheduleProposal<'a> {
    /// Height at which execution last set the proposal.
    pub block_num: u32,
    /// Schedule and version stored in the global property object.
    pub schedule: &'a ProducerAuthoritySchedule,
}

/// A header's proposed-to-pending schedule announcement disagreed with execution.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProposalError {
    /// The proposal became irreversible with space available for a pending schedule.
    #[error("header omits the eligible legacy producer schedule")]
    Missing,
    /// There was no eligible execution proposal for this block.
    #[error("header announces a legacy producer schedule without an eligible proposal")]
    Unexpected,
    /// The announced version or ordered producer authorities differ from the proposal.
    #[error("announced legacy producer schedule differs from the execution proposal")]
    Mismatch,
}

/// Compare the normalized header announcement with the schedule execution would emit.
/// Promotion frees the pending slot for the following block. An eligible empty schedule
/// still produces an announcement on chains that historically allowed empty proposals.
pub(super) fn validate_announcement(
    proposal: Option<LegacyScheduleProposal<'_>>,
    announced: Option<&ProducerAuthoritySchedule>,
    child_lib: u32,
    parent_has_pending: bool,
    wtmsig: bool,
) -> Result<(), ProposalError> {
    let eligible = proposal.filter(|p| p.block_num <= child_lib && !parent_has_pending);
    match (eligible, announced) {
        (None, None) => Ok(()),
        (None, Some(_)) => Err(ProposalError::Unexpected),
        (Some(_), None) => Err(ProposalError::Missing),
        (Some(p), Some(header)) if matches_wire_form(p.schedule, header, wtmsig) => Ok(()),
        (Some(_), Some(_)) => Err(ProposalError::Mismatch),
    }
}

// Spring's make_block_header writes exactly one key per producer before WTMSIG.
// Decoding that legacy wire form restores threshold 1 and weight 1.
fn matches_wire_form(
    proposal: &ProducerAuthoritySchedule,
    header: &ProducerAuthoritySchedule,
    wtmsig: bool,
) -> bool {
    if wtmsig {
        return proposal == header;
    }
    proposal.version == header.version
        && proposal.producers.len() == header.producers.len()
        && proposal
            .producers
            .iter()
            .zip(&header.producers)
            .all(|(proposed, announced)| {
                let BlockSigningAuthority::V0(source) = &proposed.authority;
                let BlockSigningAuthority::V0(normalized) = &announced.authority;
                let ([source_key], [header_key]) =
                    (source.keys.as_slice(), normalized.keys.as_slice())
                else {
                    return false;
                };
                proposed.producer_name == announced.producer_name
                    && u32::from(source_key.weight) == source.threshold
                    && normalized.threshold == 1
                    && header_key.weight == 1
                    && source_key.key == header_key.key
            })
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{
        BlockSigningAuthorityV0, KeyWeight, Name, ProducerAuthority, WirePublicKey,
    };

    fn producer(n: u8) -> ProducerAuthority {
        ProducerAuthority {
            producer_name: Name(u64::from(n)),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: WirePublicKey::K1([n; 33]),
                    weight: 1,
                }],
            }),
        }
    }

    #[test]
    fn irreversible_proposal_must_be_announced_exactly_when_the_slot_is_free() {
        let schedule = ProducerAuthoritySchedule {
            version: 3,
            producers: vec![producer(1)],
        };
        let proposal = Some(LegacyScheduleProposal {
            block_num: 10,
            schedule: &schedule,
        });
        for (stored, lib, parent_pending, eligible) in [
            (None, 12, false, false),    // no execution proposal
            (proposal, 9, false, false), // proposed block still reversible
            (proposal, 11, true, false), // occupied on the parent, even if promoted now
            (proposal, 10, false, true), // equality with the child's LIB
            (proposal, 11, false, true), // eligible proposal waiting for a free slot
        ] {
            let validate = |announcement| {
                validate_announcement(stored, announcement, lib, parent_pending, true)
            };
            if eligible {
                assert_eq!(validate(Some(&schedule)), Ok(()));
                assert_eq!(validate(None), Err(ProposalError::Missing));
            } else {
                assert_eq!(validate(None), Ok(()));
                assert_eq!(validate(Some(&schedule)), Err(ProposalError::Unexpected));
            }
        }
    }

    #[test]
    fn equality_includes_version_producer_order_and_signing_authorities() {
        let schedule = ProducerAuthoritySchedule {
            version: 3,
            producers: vec![producer(1), producer(2)],
        };
        let proposal = Some(LegacyScheduleProposal {
            block_num: 10,
            schedule: &schedule,
        });
        let mut new_version = schedule.clone();
        new_version.version += 1;
        let mut reordered = schedule.clone();
        reordered.producers.reverse();
        let mut new_authority = schedule.clone();
        new_authority.producers[0].authority = producer(3).authority;
        for announcement in [&new_version, &reordered, &new_authority] {
            assert_eq!(
                validate_announcement(proposal, Some(announcement), 10, false, true),
                Err(ProposalError::Mismatch)
            );
        }
    }

    #[test]
    fn legacy_wire_downgrades_one_key_but_wtmsig_compares_its_weight() {
        let normalized = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![producer(1)],
        };
        let mut proposed = normalized.clone();
        let BlockSigningAuthority::V0(auth) = &mut proposed.producers[0].authority;
        auth.threshold = 2;
        auth.keys[0].weight = 2;
        let check = |schedule, wtmsig| {
            validate_announcement(
                Some(LegacyScheduleProposal {
                    block_num: 10,
                    schedule,
                }),
                Some(&normalized),
                10,
                false,
                wtmsig,
            )
        };
        assert_eq!(check(&proposed, false), Ok(()));
        assert_eq!(check(&proposed, true), Err(ProposalError::Mismatch));
        assert!(matches_wire_form(&proposed, &proposed, true));

        let mut invalid_threshold = proposed.clone();
        let BlockSigningAuthority::V0(auth) = &mut invalid_threshold.producers[0].authority;
        auth.threshold = 1;
        assert_eq!(
            check(&invalid_threshold, false),
            Err(ProposalError::Mismatch)
        );

        let mut multiple_keys = proposed.clone();
        let BlockSigningAuthority::V0(auth) = &mut multiple_keys.producers[0].authority;
        auth.keys.push(KeyWeight {
            key: WirePublicKey::K1([2; 33]),
            weight: 1,
        });
        assert_eq!(check(&multiple_keys, false), Err(ProposalError::Mismatch));
    }

    #[test]
    fn historical_empty_proposal_requires_an_explicit_empty_announcement() {
        let empty = ProducerAuthoritySchedule {
            version: 2,
            producers: vec![],
        };
        let proposal = Some(LegacyScheduleProposal {
            block_num: 10,
            schedule: &empty,
        });
        assert_eq!(
            validate_announcement(proposal, Some(&empty), 10, false, true),
            Ok(())
        );
        assert_eq!(
            validate_announcement(proposal, None, 10, false, true),
            Err(ProposalError::Missing)
        );
        assert_eq!(
            validate_announcement(None, Some(&empty), 10, false, true),
            Err(ProposalError::Unexpected)
        );
    }
}

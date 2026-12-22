//! Producer-local priority lane budget (`[producer.priority_lane]`, Phase 1).
//!
//! The node hands the producer two candidate lists: the transactions its priority rules lift
//! (the lane) and the rest in arrival order (FIFO). The lane runs first, within a share of the
//! block's CPU and NET and a CPU cap per transaction. A lane transaction the lane cannot or may
//! no longer take is not dropped: it goes back among the FIFO candidates at its arrival
//! position, and the FIFO part of the block runs it there like any other transaction. So does
//! a lane transaction that failed in the lane: its attempt is undone, and only FIFO decides
//! whether it fails. A rule can therefore only move a transaction forward. It can never fail,
//! failure-bill or evict one that FIFO would have run.
//!
//! The one cost a lane attempt can leave is its own CPU: an attempt the lane cap stopped, or
//! one that failed, is charged to its accounts' subjective CPU (no failure counted, and only
//! after the block has run every candidate), and the transaction is never lifted again.
//! Without that, a sender could burn the lane's share of every block for free.
//!
//! None of this is consensus. Validators never see the lane: they apply the produced block like
//! any other. See `docs/priority-lane.md`.

use std::collections::BTreeSet;
use std::fmt;

use antelope_primitives::{Checksum256, Name};

/// Largest share of a block's CPU or NET budget the priority lane may take, in percent. The
/// rest (at least half of every block) is left to FIFO order.
pub const MAX_PRIORITY_LANE_SHARE_PCT: u8 = 50;

/// Smallest per-transaction CPU cap of the priority lane, in microseconds. Below it the cap
/// would stop nearly every transaction.
pub const MIN_PRIORITY_LANE_TRX_CPU_US: u64 = 500;

/// Why [`PriorityLaneLimits::new`] refused a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PriorityLaneLimitsError {
    /// A CPU or NET share outside `1..=MAX_PRIORITY_LANE_SHARE_PCT`.
    Share {
        /// The resource the share is for (`"cpu"` or `"net"`).
        resource: &'static str,
        /// The refused share.
        pct: u8,
    },
    /// A per-transaction CPU cap below [`MIN_PRIORITY_LANE_TRX_CPU_US`].
    MaxTrxCpuTooLow(u64),
}

impl fmt::Display for PriorityLaneLimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Share { resource, pct } => write!(
                f,
                "priority lane {resource} share {pct}% must be in 1..={MAX_PRIORITY_LANE_SHARE_PCT}"
            ),
            Self::MaxTrxCpuTooLow(us) => write!(
                f,
                "priority lane max_trx_cpu_us {us} must be >= {MIN_PRIORITY_LANE_TRX_CPU_US}"
            ),
        }
    }
}

impl std::error::Error for PriorityLaneLimitsError {}

/// Validated budget of a priority lane. Built once from node config.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityLaneLimits {
    cpu_share_pct: u8,
    net_share_pct: u8,
    max_trx_cpu_us: u64,
}

impl PriorityLaneLimits {
    /// Validates the shares (`1..=MAX_PRIORITY_LANE_SHARE_PCT` percent of the block budget)
    /// and the per-transaction CPU cap (`>= MIN_PRIORITY_LANE_TRX_CPU_US`).
    pub fn new(
        cpu_share_pct: u8,
        net_share_pct: u8,
        max_trx_cpu_us: u64,
    ) -> Result<Self, PriorityLaneLimitsError> {
        for (resource, pct) in [("cpu", cpu_share_pct), ("net", net_share_pct)] {
            if !(1..=MAX_PRIORITY_LANE_SHARE_PCT).contains(&pct) {
                return Err(PriorityLaneLimitsError::Share { resource, pct });
            }
        }
        if max_trx_cpu_us < MIN_PRIORITY_LANE_TRX_CPU_US {
            return Err(PriorityLaneLimitsError::MaxTrxCpuTooLow(max_trx_cpu_us));
        }
        Ok(Self {
            cpu_share_pct,
            net_share_pct,
            max_trx_cpu_us,
        })
    }

    /// Share of the block CPU budget the lane may take, in percent.
    #[must_use]
    pub const fn cpu_share_pct(&self) -> u8 {
        self.cpu_share_pct
    }

    /// Share of the block NET limit the lane may take, in percent.
    #[must_use]
    pub const fn net_share_pct(&self) -> u8 {
        self.net_share_pct
    }

    /// CPU cap of one lane transaction, in microseconds.
    #[must_use]
    pub const fn max_trx_cpu_us(&self) -> u64 {
        self.max_trx_cpu_us
    }
}

/// The priority lane of one produced block.
///
/// The block's candidates are the first `len` lane candidates, in lane order, followed by the
/// FIFO candidates in arrival order. `arrival` holds the arrival rank of every candidate, lane
/// and FIFO alike: a lane candidate sent back to FIFO runs at its rank among the FIFO ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityLane {
    /// Number of leading candidates that form the lane.
    pub len: usize,
    /// Arrival rank of each candidate; ascending over the FIFO candidates.
    pub arrival: Vec<u64>,
    /// The lane's budget.
    pub limits: PriorityLaneLimits,
}

/// What the priority lane of one produced block did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriorityLaneOutcome {
    /// Lane candidates offered by the node.
    pub candidates: u32,
    /// Lane candidates included in the block from the lane.
    pub included: u32,
    /// Lane candidates sent back to FIFO: the lane was spent or too small for them, an earlier
    /// lane transaction of one of their accounts was sent back, or their lane attempt was
    /// stopped or failed.
    pub demoted: u32,
    /// Lane candidates the block itself turned away before the lane looked at them (block CPU
    /// spent, production deadline, failure throttle): `candidates - included - demoted`.
    pub deferred: u32,
    /// CPU the lane used: billed CPU of included transactions plus the elapsed time of undone
    /// attempts.
    pub cpu_us: u64,
    /// The lane's CPU budget in this block.
    pub cpu_budget_us: u64,
    /// NET the lane's included transactions used, in bytes.
    pub net_bytes: u64,
    /// The lane's NET budget in this block, in bytes.
    pub net_budget_bytes: u64,
    /// Lane candidates the node must not lift again: their lane attempt ran into the
    /// per-transaction cap or failed (undone, charged to the lane and to their accounts'
    /// subjective CPU), or they need more NET than the whole lane share. A candidate sent back
    /// only because this block's lane was spent, or because the block ran out of CPU or time,
    /// is not listed: it may be lifted again.
    pub stopped_trx_ids: Vec<Checksum256>,
}

/// Why the lane does not run a candidate ([`PriorityLaneMeter::refusal`]). Either way the
/// candidate goes back to FIFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaneRefusal {
    /// Not in this block: the lane budget left is too small, or an earlier lane transaction of
    /// one of its accounts went back to FIFO.
    NotNow,
    /// Never: it needs more NET than the whole lane share.
    Never,
}

/// Charges the priority lane of the block being produced.
#[derive(Debug)]
pub(crate) struct PriorityLaneMeter {
    max_trx_cpu_us: u64,
    /// Accounts with a lane candidate sent back to FIFO: their later lane candidates go back
    /// too, so none of them overtakes it.
    held: BTreeSet<Name>,
    outcome: PriorityLaneOutcome,
}

impl PriorityLaneMeter {
    /// The lane budget is a share of the block's CPU budget, and of the wall time left before
    /// the production deadline when there is one, so a late block start shrinks it too.
    pub(crate) fn new(
        lane: &PriorityLane,
        block_cpu_budget_us: u64,
        block_net_limit: u64,
        remaining_wall_us: Option<u64>,
    ) -> Self {
        let limits = lane.limits;
        let cpu_base_us =
            remaining_wall_us.map_or(block_cpu_budget_us, |wall| wall.min(block_cpu_budget_us));
        Self {
            max_trx_cpu_us: limits.max_trx_cpu_us,
            held: BTreeSet::new(),
            outcome: PriorityLaneOutcome {
                candidates: u32::try_from(lane.len).unwrap_or(u32::MAX),
                cpu_budget_us: share_of(cpu_base_us, limits.cpu_share_pct),
                net_budget_bytes: share_of(block_net_limit, limits.net_share_pct),
                ..PriorityLaneOutcome::default()
            },
        }
    }

    /// The per-transaction CPU cap of lane transactions.
    pub(crate) const fn max_trx_cpu_us(&self) -> u64 {
        self.max_trx_cpu_us
    }

    /// Why the next lane candidate, authorized by `authorizers` and needing `net_bytes` of NET
    /// to start, must go back to FIFO, or `None` if the lane can run it. The lane runs a
    /// candidate only with a whole per-transaction cap of CPU left.
    pub(crate) fn refusal(&self, authorizers: &[Name], net_bytes: u64) -> Option<LaneRefusal> {
        let o = &self.outcome;
        if net_bytes > o.net_budget_bytes {
            return Some(LaneRefusal::Never);
        }
        let held = authorizers.iter().any(|a| self.held.contains(a));
        let cpu_spent = o.cpu_us.saturating_add(self.max_trx_cpu_us) > o.cpu_budget_us;
        let net_spent = o.net_bytes.saturating_add(net_bytes) > o.net_budget_bytes;
        (held || cpu_spent || net_spent).then_some(LaneRefusal::NotNow)
    }

    /// A lane candidate was included, billed `cpu_us` and `net_bytes`.
    pub(crate) fn record_included(&mut self, cpu_us: u64, net_bytes: u64) {
        let o = &mut self.outcome;
        o.included = o.included.saturating_add(1);
        o.cpu_us = o.cpu_us.saturating_add(cpu_us);
        o.net_bytes = o.net_bytes.saturating_add(net_bytes);
    }

    /// A lane candidate authorized by `authorizers` goes back to FIFO, and holds its accounts'
    /// later lane candidates back with it. The lane pays `attempt_us`, the time an undone
    /// attempt ran in the lane (`0` if it did not run). `never_again` names it when the node
    /// must not lift it again.
    pub(crate) fn record_demoted(
        &mut self,
        authorizers: &[Name],
        attempt_us: u64,
        never_again: Option<Checksum256>,
    ) {
        self.held.extend(authorizers.iter().copied());
        let o = &mut self.outcome;
        o.demoted = o.demoted.saturating_add(1);
        o.cpu_us = o.cpu_us.saturating_add(attempt_us);
        o.stopped_trx_ids.extend(never_again);
    }

    pub(crate) fn finish(self) -> PriorityLaneOutcome {
        let mut o = self.outcome;
        o.deferred = o
            .candidates
            .saturating_sub(o.included)
            .saturating_sub(o.demoted);
        o
    }
}

/// How a lane attempt that did not make it into the block ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LaneAttemptEnd {
    /// The transaction failed (an assertion, missing authority, a dependency not there yet, or
    /// the transaction's own armed CPU limit).
    Failed,
    /// Stopped by the block-side CPU limit (`BlockCpuUsageExceeded`), armed from the lane's
    /// per-transaction cap when `lane_cap_us` is `Some`, or from the block's remaining CPU when
    /// `lane_cap_us` is `None`.
    BlockCpuExceeded,
    /// Stopped by another transient budget limit: production deadline, cold WASM compile wait,
    /// compiler busy, or block NET exhaustion.
    TransientOther,
    /// Anything else (a speculative-block-full or non-deterministic engine error).
    Other,
}

/// `true` iff an undone lane attempt was the transaction's own doing: it failed (including at
/// its own armed CPU limit), or it was stopped by the block-side CPU limit while the lane's
/// per-transaction cap bound the attempt (`lane_cap_us.is_some()`). Such an attempt is charged
/// to its accounts and the transaction is never lifted again.
///
/// The stop is classified by the armed limit rather than wall-clock `attempt_us >= cap_us`:
/// compiled WASM engines count whole epoch ticks and can stop a transaction slightly before
/// `cap_us` elapses. The production deadline, the block's own remaining CPU (`lane_cap_us` is
/// `None`), a compile wait or busy compiler, block NET exhaustion, and non-deterministic errors
/// are not the transaction's doing.
pub(crate) fn lane_attempt_was_own_doing(
    end: LaneAttemptEnd,
    lane_cap_us: Option<u64>,
    production_deadline_hit: bool,
) -> bool {
    if production_deadline_hit {
        return false;
    }
    match end {
        LaneAttemptEnd::Failed => true,
        LaneAttemptEnd::BlockCpuExceeded => lane_cap_us.is_some(),
        LaneAttemptEnd::TransientOther | LaneAttemptEnd::Other => false,
    }
}

/// The order a produced block tries its candidates in: the lane first, then the FIFO
/// candidates merged by arrival rank with the lane candidates sent back to FIFO. Without a lane
/// it is the candidate order itself.
#[derive(Debug)]
pub(crate) struct CandidateOrder<'a> {
    lane_len: usize,
    total: usize,
    arrival: &'a [u64],
    next_lane: usize,
    demoted: Vec<usize>,
    fifo: Option<std::vec::IntoIter<usize>>,
}

impl<'a> CandidateOrder<'a> {
    /// `arrival` holds one rank per candidate when `lane_len > 0`.
    pub(crate) fn new(total: usize, lane_len: usize, arrival: &'a [u64]) -> Self {
        Self {
            lane_len: lane_len.min(total),
            total,
            arrival,
            next_lane: 0,
            demoted: Vec::new(),
            fifo: None,
        }
    }

    /// The next candidate index, and whether it runs in the lane.
    pub(crate) fn next_candidate(&mut self) -> Option<(usize, bool)> {
        if self.next_lane < self.lane_len {
            self.next_lane += 1;
            return Some((self.next_lane - 1, true));
        }
        if self.fifo.is_none() {
            self.fifo = Some(self.merged_fifo().into_iter());
        }
        self.fifo
            .as_mut()
            .and_then(Iterator::next)
            .map(|idx| (idx, false))
    }

    /// Sends the lane candidate at `idx` back to FIFO.
    pub(crate) fn demote(&mut self, idx: usize) {
        self.demoted.push(idx);
    }

    /// The FIFO candidates and the demoted lane candidates, by arrival rank. Stable: equal
    /// ranks keep FIFO candidates first, then demoted ones in lane order.
    fn merged_fifo(&self) -> Vec<usize> {
        if self.demoted.is_empty() {
            return (self.lane_len..self.total).collect();
        }
        let rank = |idx: usize| self.arrival.get(idx).copied().unwrap_or(u64::MAX);
        let mut demoted = self.demoted.clone();
        demoted.sort_by_key(|&idx| rank(idx));
        let mut merged = Vec::with_capacity(self.total - self.lane_len + demoted.len());
        let mut lane = demoted.into_iter().peekable();
        for idx in self.lane_len..self.total {
            while let Some(&back) = lane.peek()
                && rank(back) < rank(idx)
            {
                merged.push(back);
                lane.next();
            }
            merged.push(idx);
        }
        merged.extend(lane);
        merged
    }
}

/// `pct` percent of `total`, rounded down.
fn share_of(total: u64, pct: u8) -> u64 {
    let share = u128::from(total) * u128::from(pct) / 100;
    u64::try_from(share).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::*;

    fn lane(len: usize, cpu_pct: u8, net_pct: u8, max_trx_cpu_us: u64) -> PriorityLane {
        PriorityLane {
            len,
            arrival: (0..len as u64).collect(),
            limits: PriorityLaneLimits::new(cpu_pct, net_pct, max_trx_cpu_us).unwrap(),
        }
    }

    fn n(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn id(tag: u8) -> Checksum256 {
        Checksum256::from_bytes([tag; 32])
    }

    #[test]
    fn limits_refuse_shares_outside_floor_and_a_tiny_trx_cap() {
        assert!(PriorityLaneLimits::new(1, 1, MIN_PRIORITY_LANE_TRX_CPU_US).is_ok());
        assert!(PriorityLaneLimits::new(50, 50, 30_000).is_ok());
        assert_eq!(
            PriorityLaneLimits::new(0, 10, 5_000),
            Err(PriorityLaneLimitsError::Share {
                resource: "cpu",
                pct: 0
            })
        );
        assert_eq!(
            PriorityLaneLimits::new(10, 51, 5_000),
            Err(PriorityLaneLimitsError::Share {
                resource: "net",
                pct: 51
            })
        );
        assert_eq!(
            PriorityLaneLimits::new(10, 10, MIN_PRIORITY_LANE_TRX_CPU_US - 1),
            Err(PriorityLaneLimitsError::MaxTrxCpuTooLow(
                MIN_PRIORITY_LANE_TRX_CPU_US - 1
            ))
        );
    }

    #[test]
    fn meter_budgets_are_shares_of_the_block_and_of_the_time_left() {
        let out =
            PriorityLaneMeter::new(&lane(3, 25, 10, 2_000), 200_000, 1_048_576, None).finish();
        assert_eq!(out.candidates, 3);
        assert_eq!(out.cpu_budget_us, 50_000);
        assert_eq!(out.net_budget_bytes, 104_857);
        // A late start: 40 ms of the slot left.
        let late =
            PriorityLaneMeter::new(&lane(3, 25, 10, 2_000), 200_000, 1_048_576, Some(40_000))
                .finish();
        assert_eq!(late.cpu_budget_us, 10_000);
    }

    #[test]
    fn meter_needs_a_whole_trx_cap_of_cpu_and_charges_every_attempt() {
        let mut meter = PriorityLaneMeter::new(&lane(5, 10, 10, 2_000), 50_000, 10_000, None);
        assert_eq!(meter.refusal(&[n("alice")], 100), None);
        meter.record_included(1_000, 200);
        meter.record_demoted(&[n("dave")], 500, None);
        meter.record_demoted(&[n("bob")], 1_500, Some(id(1)));
        // 3_000us used of 5_000us: exactly one cap left.
        assert_eq!(meter.refusal(&[n("carol")], 0), None);
        meter.record_included(1, 0);
        assert_eq!(
            meter.refusal(&[n("carol")], 0),
            Some(LaneRefusal::NotNow),
            "less than one cap left"
        );
        meter.record_demoted(&[n("carol")], 0, None);
        let out = meter.finish();
        assert_eq!(
            (out.included, out.demoted, out.deferred),
            (2, 3, 0),
            "{out:?}"
        );
        assert_eq!(out.cpu_us, 3_001);
        assert_eq!(out.net_bytes, 200);
        assert_eq!(out.stopped_trx_ids, vec![id(1)]);
    }

    #[test]
    fn a_demoted_candidate_holds_back_only_its_own_accounts() {
        let mut meter = PriorityLaneMeter::new(&lane(4, 50, 1, 2_000), 200_000, 10_000, None);
        // Bigger than the whole lane NET budget (100 bytes): never for this lane.
        assert_eq!(meter.refusal(&[n("alice")], 101), Some(LaneRefusal::Never));
        meter.record_demoted(&[n("alice")], 0, Some(id(1)));
        assert_eq!(
            meter.refusal(&[n("bob"), n("alice")], 1),
            Some(LaneRefusal::NotNow),
            "alice held"
        );
        assert_eq!(meter.refusal(&[n("bob")], 100), None);
        meter.record_included(10, 100);
        // The lane NET share is spent, but a candidate that fits an empty lane may come back.
        assert_eq!(meter.refusal(&[n("bob")], 1), Some(LaneRefusal::NotNow));
    }

    #[test]
    fn only_a_failure_or_armed_lane_cap_stop_is_the_transactions_doing() {
        use LaneAttemptEnd::{BlockCpuExceeded, Failed, Other, TransientOther};
        // Permanent failures (contract failure or transaction's own armed CPU limit).
        assert!(lane_attempt_was_own_doing(Failed, None, false));
        assert!(lane_attempt_was_own_doing(Failed, Some(2_000), false));
        // Block-side CPU stop when the lane cap bound the attempt: own doing regardless of
        // wall-clock elapsed time (compiled engines can stop slightly before `cap_us`).
        assert!(lane_attempt_was_own_doing(
            BlockCpuExceeded,
            Some(2_000),
            false
        ));
        // Block-side CPU stop when the block's own remaining CPU bound the attempt (`None`,
        // including a tie `max_trx_cpu_us == block_cpu_left_us`): not the transaction's doing.
        assert!(!lane_attempt_was_own_doing(BlockCpuExceeded, None, false));
        // Other transient budget stops (production deadline, cold WASM compile wait, compiler
        // busy, block NET exhaustion) are never the transaction's doing.
        assert!(!lane_attempt_was_own_doing(
            TransientOther,
            Some(2_000),
            false
        ));
        assert!(!lane_attempt_was_own_doing(TransientOther, None, false));
        // The production deadline is never the transaction's doing.
        assert!(!lane_attempt_was_own_doing(Failed, None, true));
        assert!(!lane_attempt_was_own_doing(
            BlockCpuExceeded,
            Some(2_000),
            true
        ));
        // Speculative-block-full and non-deterministic engine errors are never own doing.
        assert!(!lane_attempt_was_own_doing(Other, Some(2_000), false));
        assert!(!lane_attempt_was_own_doing(Other, None, false));
    }

    #[test]
    fn order_runs_the_lane_then_fifo_with_demoted_candidates_at_their_arrival() {
        // Lane candidates 0..3 arrived 5, 1, 9; FIFO candidates 3..6 arrived 2, 6, 7.
        let arrival = [5, 1, 9, 2, 6, 7];
        let mut order = CandidateOrder::new(6, 3, &arrival);
        let mut seen = Vec::new();
        while let Some((idx, in_lane)) = order.next_candidate() {
            seen.push((idx, in_lane));
            if in_lane && idx != 1 {
                order.demote(idx);
            }
        }
        assert_eq!(
            seen,
            vec![
                (0, true),
                (1, true),
                (2, true),
                (3, false),
                (0, false),
                (4, false),
                (5, false),
                (2, false),
            ]
        );
    }

    #[test]
    fn order_without_a_lane_is_the_candidate_order() {
        let mut order = CandidateOrder::new(3, 0, &[]);
        let seen: Vec<_> = std::iter::from_fn(|| order.next_candidate()).collect();
        assert_eq!(seen, vec![(0, false), (1, false), (2, false)]);
    }
}

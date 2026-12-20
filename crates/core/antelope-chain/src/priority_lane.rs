//! Producer-local priority lane budget (`[producer.priority_lane]`, Phase 1).
//!
//! The node puts the transactions its priority rules lift at the front of the candidate list.
//! This module bounds what that front part may take from a block the node produces: a share of
//! the block CPU and NET budgets, and a CPU cap per transaction. Failed and deferred attempts
//! are charged to the lane too, so a lane full of failing transactions closes as fast as one
//! full of good ones. The rest of the block is the FIFO floor.
//!
//! None of this is consensus. Validators never see the lane: they apply the produced block like
//! any other. See `docs/priority-lane.md`.

use std::fmt;

/// Largest share of a block's CPU or NET budget the priority lane may take, in percent. The
/// rest (at least half of every block) is left to FIFO order.
pub const MAX_PRIORITY_LANE_SHARE_PCT: u8 = 50;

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
    /// A zero per-transaction CPU cap.
    ZeroMaxTrxCpu,
}

impl fmt::Display for PriorityLaneLimitsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Share { resource, pct } => write!(
                f,
                "priority lane {resource} share {pct}% must be in 1..={MAX_PRIORITY_LANE_SHARE_PCT}"
            ),
            Self::ZeroMaxTrxCpu => f.write_str("priority lane max_trx_cpu_us must be >= 1"),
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
    /// and the per-transaction CPU cap (`>= 1` us).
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
        if max_trx_cpu_us == 0 {
            return Err(PriorityLaneLimitsError::ZeroMaxTrxCpu);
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

    /// CPU cap of one lane transaction in microseconds. A lane transaction that runs past it
    /// fails, exactly as one that runs past the node's `max_transaction_time`.
    #[must_use]
    pub const fn max_trx_cpu_us(&self) -> u64 {
        self.max_trx_cpu_us
    }
}

/// The priority lane of one produced block: the first `len` candidate transactions, bounded by
/// `limits`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityLane {
    /// Number of leading candidates that form the lane.
    pub len: usize,
    /// The lane's budget.
    pub limits: PriorityLaneLimits,
}

/// What the priority lane of one produced block did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PriorityLaneOutcome {
    /// Lane candidates offered by the node. A lane candidate the block's own checks turn away
    /// before the lane's (block CPU spent, production deadline, failure throttle, oversized NET)
    /// is in none of the counts below.
    pub candidates: u32,
    /// Lane candidates included in the block.
    pub included: u32,
    /// Lane candidates that failed permanently after they started executing.
    pub failed: u32,
    /// Lane candidates left for a later block: the lane was spent or closed, or the transaction
    /// ran out of block CPU or time. The first one closes the lane.
    pub deferred: u32,
    /// CPU the lane used: billed CPU of included transactions plus the elapsed time of failed
    /// and deferred attempts.
    pub cpu_us: u64,
    /// The lane's CPU budget in this block.
    pub cpu_budget_us: u64,
    /// NET the lane's included transactions used, in bytes.
    pub net_bytes: u64,
    /// The lane's NET budget in this block, in bytes.
    pub net_budget_bytes: u64,
}

/// Charges the priority lane of the block being produced.
///
/// A lane candidate starts only while the lane has its whole per-transaction cap of CPU left,
/// so the cap is the only limit that stops a running lane transaction: running past it fails
/// the transaction for good, billed like any failure. The first lane candidate left for a later
/// block closes the lane, so no later lane candidate, of the same account or any other, goes
/// ahead of it.
#[derive(Debug)]
pub(crate) struct PriorityLaneMeter {
    len: usize,
    max_trx_cpu_us: u64,
    closed: bool,
    outcome: PriorityLaneOutcome,
}

impl PriorityLaneMeter {
    pub(crate) fn new(lane: &PriorityLane, block_cpu_budget_us: u64, block_net_limit: u64) -> Self {
        let limits = lane.limits;
        Self {
            len: lane.len,
            max_trx_cpu_us: limits.max_trx_cpu_us,
            closed: false,
            outcome: PriorityLaneOutcome {
                candidates: u32::try_from(lane.len).unwrap_or(u32::MAX),
                cpu_budget_us: share_of(block_cpu_budget_us, limits.cpu_share_pct),
                net_budget_bytes: share_of(block_net_limit, limits.net_share_pct),
                ..PriorityLaneOutcome::default()
            },
        }
    }

    /// `true` iff candidate `tx_idx` is in the lane.
    pub(crate) const fn covers(&self, tx_idx: usize) -> bool {
        tx_idx < self.len
    }

    /// The per-transaction CPU cap of lane transactions.
    pub(crate) const fn max_trx_cpu_us(&self) -> u64 {
        self.max_trx_cpu_us
    }

    /// Why the next lane candidate, needing `net_bytes` of NET to start, cannot run in this
    /// block, or `None` if the lane can take it.
    pub(crate) fn refusal(&self, net_bytes: u64) -> Option<String> {
        let o = &self.outcome;
        if self.closed {
            return Some("priority lane closed: an earlier lane transaction was deferred".into());
        }
        if o.cpu_us.saturating_add(self.max_trx_cpu_us) > o.cpu_budget_us {
            return Some(format!(
                "priority lane CPU budget exhausted ({}us of {}us used, {}us per transaction)",
                o.cpu_us, o.cpu_budget_us, self.max_trx_cpu_us
            ));
        }
        if o.net_bytes.saturating_add(net_bytes) > o.net_budget_bytes {
            return Some(format!(
                "priority lane NET budget exhausted ({} of {} bytes used, {net_bytes} needed)",
                o.net_bytes, o.net_budget_bytes
            ));
        }
        None
    }

    /// A lane candidate was left for a later block before it ran. Closes the lane.
    pub(crate) fn record_refused(&mut self) {
        self.outcome.deferred = self.outcome.deferred.saturating_add(1);
        self.closed = true;
    }

    /// A lane candidate was included, billed `cpu_us` and `net_bytes`.
    pub(crate) fn record_included(&mut self, cpu_us: u64, net_bytes: u64) {
        let o = &mut self.outcome;
        o.included = o.included.saturating_add(1);
        o.cpu_us = o.cpu_us.saturating_add(cpu_us);
        o.net_bytes = o.net_bytes.saturating_add(net_bytes);
    }

    /// A lane candidate ran for `cpu_us` and was rejected: permanently, or deferred to a later
    /// block, which closes the lane. The lane pays for the attempt either way.
    pub(crate) fn record_rejected(&mut self, cpu_us: u64, permanent: bool) {
        let o = &mut self.outcome;
        if permanent {
            o.failed = o.failed.saturating_add(1);
        } else {
            o.deferred = o.deferred.saturating_add(1);
            self.closed = true;
        }
        o.cpu_us = o.cpu_us.saturating_add(cpu_us);
    }

    pub(crate) const fn finish(self) -> PriorityLaneOutcome {
        self.outcome
    }
}

/// `pct` percent of `total`, rounded down.
fn share_of(total: u64, pct: u8) -> u64 {
    let share = u128::from(total) * u128::from(pct) / 100;
    u64::try_from(share).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane(len: usize, cpu_pct: u8, net_pct: u8, max_trx_cpu_us: u64) -> PriorityLane {
        PriorityLane {
            len,
            limits: PriorityLaneLimits::new(cpu_pct, net_pct, max_trx_cpu_us).unwrap(),
        }
    }

    #[test]
    fn limits_refuse_shares_outside_floor_and_zero_trx_cap() {
        assert!(PriorityLaneLimits::new(1, 1, 1).is_ok());
        assert!(PriorityLaneLimits::new(50, 50, 1).is_ok());
        assert_eq!(
            PriorityLaneLimits::new(0, 10, 1),
            Err(PriorityLaneLimitsError::Share {
                resource: "cpu",
                pct: 0
            })
        );
        assert_eq!(
            PriorityLaneLimits::new(10, 51, 1),
            Err(PriorityLaneLimitsError::Share {
                resource: "net",
                pct: 51
            })
        );
        assert_eq!(
            PriorityLaneLimits::new(10, 10, 0),
            Err(PriorityLaneLimitsError::ZeroMaxTrxCpu)
        );
    }

    #[test]
    fn meter_budgets_are_shares_of_the_block() {
        let meter = PriorityLaneMeter::new(&lane(3, 25, 10, 2_000), 200_000, 1_048_576);
        let out = meter.finish();
        assert_eq!(out.candidates, 3);
        assert_eq!(out.cpu_budget_us, 50_000);
        assert_eq!(out.net_budget_bytes, 104_857);
    }

    #[test]
    fn meter_needs_a_whole_trx_cap_of_cpu_and_charges_every_attempt() {
        let mut meter = PriorityLaneMeter::new(&lane(4, 10, 10, 2_000), 50_000, 10_000);
        assert!(meter.covers(3));
        assert!(!meter.covers(4));
        assert_eq!(meter.refusal(100), None);
        meter.record_included(1_000, 200);
        meter.record_rejected(2_000, true);
        // 3_000us used of 5_000us: exactly one cap left.
        assert_eq!(meter.refusal(0), None);
        meter.record_included(1, 0);
        let refused = meter.refusal(0).expect("less than one cap left");
        assert!(refused.contains("CPU budget exhausted"), "{refused}");
        meter.record_refused();
        let out = meter.finish();
        assert_eq!(
            (out.included, out.failed, out.deferred),
            (2, 1, 1),
            "{out:?}"
        );
        assert_eq!(out.cpu_us, 3_001);
        assert_eq!(out.net_bytes, 200);
    }

    #[test]
    fn meter_closes_on_net_and_stays_closed() {
        let mut meter = PriorityLaneMeter::new(&lane(3, 50, 1, 2_000), 200_000, 10_000);
        meter.record_included(100, 80);
        assert_eq!(meter.refusal(20), None);
        let refused = meter.refusal(21).expect("lane NET spent");
        assert!(refused.contains("NET budget exhausted"), "{refused}");
        meter.record_refused();
        // A smaller lane candidate after it must not go first.
        let closed = meter.refusal(1).expect("lane closed");
        assert!(closed.contains("closed"), "{closed}");
    }

    #[test]
    fn a_deferred_attempt_closes_the_lane() {
        let mut meter = PriorityLaneMeter::new(&lane(3, 50, 50, 2_000), 200_000, 10_000);
        meter.record_rejected(700, false);
        assert!(meter.refusal(0).is_some_and(|r| r.contains("closed")));
        let out = meter.finish();
        assert_eq!((out.deferred, out.cpu_us), (1, 700));
    }
}

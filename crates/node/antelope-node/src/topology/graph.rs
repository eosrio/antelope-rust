//! Deterministic, read-only summaries of already authenticated topology reports.

use std::collections::{BTreeMap, BTreeSet};

use antelope_primitives::{Checksum256, FcEncode, FcWriter, Name};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::wire::{PeerEdgeMetric, TopologyReportBody};

const WINDOW: u64 = 5;
const TRIANGLE_SLACK_MS: u16 = 20;
const MAX_ADVISOR_PRODUCERS: usize = 42;
const UNKNOWN: u16 = u16::MAX;

type Pair = (Name, Name);

fn pair(a: Name, b: Name) -> Pair {
    if a < b { (a, b) } else { (b, a) }
}

fn median<T: Ord + Copy>(mut values: Vec<T>) -> Option<T> {
    values.sort_unstable();
    values.get(values.len().saturating_sub(1) / 2).copied()
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    Corroborated = 0,
    AsymmetricOutlier = 1,
    Unilateral = 2,
    TriangleOutlier = 3,
    Imputed = 4,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CanonicalEdge {
    pub a: Name,
    pub b: Name,
    pub rtt_p50_ms: u16,
    pub rtt_p95_ms: u16,
    pub jitter_ms: Option<u16>,
    pub loss_bps: Option<u16>,
    pub block_prop_p50_ms: Option<u16>,
    pub block_prop_p95_ms: Option<u16>,
    pub rtt_trimmed_mean_ms: Option<u16>,
    pub vote_latency_p50_ms: Option<u16>,
    pub status: Evidence,
    pub observed_epochs: u8,
    pub corroborated_epochs: u8,
    pub last_observed_epoch: Option<u64>,
}

impl CanonicalEdge {
    fn evidenced(&self) -> bool {
        self.status == Evidence::Corroborated && self.loss_bps.is_some()
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct NodeSummary {
    pub producer: Name,
    pub reported_epochs: u8,
    pub last_report_epoch: Option<u64>,
    pub corroborated_peers: u16,
    pub asymmetry_strikes: u16,
    pub triangle_anomaly: bool,
    pub apply_p50_us: Option<u32>,
    pub apply_p99_us: Option<u32>,
    pub apply_max_us: Option<u32>,
    pub peak_cpu_skew_x100: Option<u16>,
    pub vote_participation_bps: Option<u16>,
    pub head_lag_blocks: Option<u16>,
    pub missed_slots_epoch: Option<u16>,
    pub active_peers: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TopologyMap {
    pub chain_id: Checksum256,
    pub epoch_id: u64,
    pub schedule_version: u32,
    pub topology_digest: Checksum256,
    pub nodes: Vec<NodeSummary>,
    pub edges: Vec<CanonicalEdge>,
    pub covered_producers: usize,
    pub coverage_bps: u16,
    pub fresh_coverage_bps: u16,
}

#[derive(Clone, Copy)]
struct Sample {
    p50: u16,
    p95: u16,
    jitter: Option<u16>,
    loss: Option<u16>,
    status: Evidence,
}

fn known(value: u16) -> Option<u16> {
    (value != UNKNOWN).then_some(value)
}

fn direct(m: &&PeerEdgeMetric) -> bool {
    m.is_direct()
        && m.sample_count() > 0
        && m.rtt_p50_ms != UNKNOWN
        && m.rtt_p95_ms != UNKNOWN
        && m.rtt_p95_ms >= m.rtt_p50_ms
}

fn rtts_agree(a: u16, b: u16) -> bool {
    a.abs_diff(b) <= 15.max(a.min(b) / 4)
}

fn penalized(ms: u16) -> u16 {
    ms.saturating_add(15.max(ms / 4)).min(UNKNOWN - 1)
}

fn observe(ab: Option<&PeerEdgeMetric>, ba: Option<&PeerEdgeMetric>) -> Option<Sample> {
    let (ab, ba) = (ab.filter(direct), ba.filter(direct));
    match (ab, ba) {
        (Some(left), Some(right)) => {
            let (lo, hi) = (
                left.rtt_p50_ms.min(right.rtt_p50_ms),
                left.rtt_p50_ms.max(right.rtt_p50_ms),
            );
            let medians_agree = rtts_agree(lo, hi);
            let p50 = if medians_agree {
                lo + (hi - lo) / 2
            } else {
                hi
            };
            let tails_agree = rtts_agree(left.rtt_p95_ms, right.rtt_p95_ms);
            let loss_pair = known(left.loss_bps).zip(known(right.loss_bps));
            // Loss is in basis points. Use the relative tolerance without the
            // millisecond floor: a positive loss needs support from both peers.
            let losses_agree = loss_pair.is_some_and(|(a, b)| a.abs_diff(b) <= a.min(b) / 4);
            let agrees = medians_agree && tails_agree && losses_agree;
            let lower_tail = left.rtt_p95_ms.min(right.rtt_p95_ms);
            Some(Sample {
                // A midpoint can exceed one endpoint's entire measured tail. Lower
                // the midpoint in that case to preserve p50 <= p95 without inventing
                // a tail above the value both peers measured.
                p50: if agrees { p50.min(lower_tail) } else { p50 },
                // The lower corroborated tail and loss are supported by both
                // directions. A lone high value cannot create a worst-hop saving.
                // Keep upper values visible for disputed links, which cannot vote.
                p95: if agrees {
                    lower_tail
                } else {
                    left.rtt_p95_ms.max(right.rtt_p95_ms)
                },
                jitter: known(left.jitter_ms).max(known(right.jitter_ms)),
                loss: loss_pair.map(|(a, b)| if agrees { a.min(b) } else { a.max(b) }),
                status: if agrees {
                    Evidence::Corroborated
                } else {
                    Evidence::AsymmetricOutlier
                },
            })
        }
        (Some(m), None) | (None, Some(m)) => Some(Sample {
            p50: penalized(m.rtt_p50_ms),
            p95: penalized(m.rtt_p95_ms),
            jitter: known(m.jitter_ms),
            loss: known(m.loss_bps),
            status: Evidence::Unilateral,
        }),
        (None, None) => None,
    }
}

type Directions<'a> = (Option<&'a PeerEdgeMetric>, Option<&'a PeerEdgeMetric>);

#[derive(Default)]
struct History {
    rtt: Vec<(u64, Sample)>,
    prop: Vec<u16>,
    prop_p95: Vec<u16>,
    vote: Vec<u16>,
}

fn record_epoch(
    epoch: u64,
    reports: &[&TopologyReportBody],
    active: &BTreeSet<Name>,
    history: &mut BTreeMap<Pair, History>,
    strikes: &mut BTreeMap<Name, u16>,
    anomalies: &mut BTreeSet<Name>,
) {
    let mut directions: BTreeMap<Pair, Directions<'_>> = BTreeMap::new();
    for report in reports {
        for m in &report.edges {
            if m.peer_producer == report.reporter
                || !active.contains(&m.peer_producer)
                || m.sample_count() == 0
            {
                continue;
            }
            let key = pair(report.reporter, m.peer_producer);
            let reports = directions.entry(key).or_default();
            if report.reporter == key.0 {
                reports.0 = Some(m);
            } else {
                reports.1 = Some(m);
            }
        }
    }
    let mut initial = BTreeMap::new();
    for (&key, &(left, right)) in &directions {
        let h = history.entry(key).or_default();
        if let Some(v) = [left, right]
            .into_iter()
            .flatten()
            .filter_map(|m| known(m.block_prop_p50_ms))
            .max()
        {
            h.prop.push(v);
        }
        if let Some(v) = [left, right]
            .into_iter()
            .flatten()
            .filter_map(|m| known(m.vote_latency_p50_ms))
            .max()
        {
            h.vote.push(v);
        }
        if let Some(v) = [left, right]
            .into_iter()
            .flatten()
            .filter_map(|m| known(m.block_prop_p95_ms))
            .max()
        {
            h.prop_p95.push(v);
        }
        if let Some(sample) = observe(left, right) {
            // The RFC strike is for a low median claim. Tail/loss disagreement
            // makes the hop ineligible without assigning blame to either side.
            if let (Some(a), Some(b)) = (left.filter(direct), right.filter(direct))
                && !rtts_agree(a.rtt_p50_ms, b.rtt_p50_ms)
            {
                let low = if a.rtt_p50_ms < b.rtt_p50_ms {
                    key.0
                } else {
                    key.1
                };
                *strikes.entry(low).or_default() += 1;
            }
            initial.insert(key, sample);
        }
    }

    // Only independently corroborated sides can set a lower bound. Use the untouched
    // matrix for every comparison so triangle results never depend on traversal order.
    let mut floors = BTreeMap::new();
    let mut counts: BTreeMap<Name, (u32, u32)> = BTreeMap::new();
    for (&(a, b), &(left, right)) in &directions {
        for &c in active {
            let (Some(ac), Some(bc)) = (initial.get(&pair(a, c)), initial.get(&pair(b, c))) else {
                continue;
            };
            if ac.status != Evidence::Corroborated || bc.status != Evidence::Corroborated {
                continue;
            }
            let floor = ac.p50.abs_diff(bc.p50).saturating_sub(TRIANGLE_SLACK_MS);
            let best = floors.entry((a, b)).or_insert(0u16);
            *best = (*best).max(floor);
            for (reporter, m) in [(a, left), (b, right)] {
                if let Some(m) = m.filter(direct) {
                    let (violations, total) = counts.entry(reporter).or_default();
                    *total += 1;
                    *violations += u32::from(m.rtt_p50_ms < floor);
                }
            }
        }
    }
    let anomalous: BTreeSet<_> = counts
        .into_iter()
        .filter_map(|(name, (bad, total))| (total >= 4 && bad * 10 > total * 3).then_some(name))
        .collect();
    anomalies.extend(anomalous.iter().copied());
    for (key, mut sample) in initial {
        if sample.status == Evidence::Unilateral {
            let reporter = if directions[&key].0.filter(direct).is_some() {
                key.0
            } else {
                key.1
            };
            if anomalous.contains(&reporter) {
                continue;
            }
        }
        if let Some(&floor) = floors.get(&key)
            && sample.p50 < floor
        {
            sample.status = Evidence::TriangleOutlier;
            sample.p50 = floor;
            sample.p95 = sample.p95.max(floor);
        }
        history.entry(key).or_default().rtt.push((epoch, sample));
    }
}

impl TopologyMap {
    /// Aggregate at most five complete epochs from an authenticated report store.
    /// Equal-sequence equivocations are excluded regardless of arrival order.
    pub fn build<'a>(
        chain_id: Checksum256,
        epoch_id: u64,
        schedule_version: u32,
        producers: &[Name],
        reports: impl IntoIterator<Item = &'a TopologyReportBody>,
    ) -> Result<Self> {
        ensure!(
            producers.len() <= 64,
            "topology map supports at most 64 producers"
        );
        let active: BTreeSet<_> = producers.iter().copied().collect();
        ensure!(
            active.len() == producers.len() && !active.contains(&Name(0)),
            "duplicate or empty active producer"
        );
        let mut selected: BTreeMap<_, (u64, Option<&TopologyReportBody>)> = BTreeMap::new();
        for r in reports {
            if r.version != 1
                || r.schedule_version != schedule_version
                || !active.contains(&r.reporter)
                || r.chain_id_prefix != chain_id.0[..8]
                || !(epoch_id.saturating_sub(WINDOW - 1)..=epoch_id).contains(&r.epoch_id)
            {
                continue;
            }
            let (seq, value) = selected
                .entry((r.epoch_id, r.reporter))
                .or_insert((r.seq, Some(r)));
            if r.seq > *seq {
                (*seq, *value) = (r.seq, Some(r));
            } else if *seq == r.seq && *value != Some(r) {
                *value = None;
            }
        }
        let mut epochs: BTreeMap<u64, Vec<_>> = BTreeMap::new();
        let mut by_node: BTreeMap<Name, Vec<_>> = BTreeMap::new();
        for (_, report) in selected.into_values() {
            if let Some(r) = report {
                epochs.entry(r.epoch_id).or_default().push(r);
                by_node.entry(r.reporter).or_default().push(r);
            }
        }
        let mut history = BTreeMap::new();
        let mut strikes = BTreeMap::new();
        let mut anomalies = BTreeSet::new();
        for (epoch, reports) in epochs {
            record_epoch(
                epoch,
                &reports,
                &active,
                &mut history,
                &mut strikes,
                &mut anomalies,
            );
        }
        let mut edges = Vec::new();
        let mut corroborated = BTreeMap::new();
        let mut peers: BTreeMap<Name, u16> = BTreeMap::new();
        for &a in &active {
            for &b in active.range((std::ops::Bound::Excluded(a), std::ops::Bound::Unbounded)) {
                let h = history.remove(&(a, b)).unwrap_or_default();
                let good: Vec<_> = h
                    .rtt
                    .iter()
                    .filter(|(_, s)| s.status == Evidence::Corroborated)
                    .collect();
                let obs: Vec<_> = if good.is_empty() {
                    h.rtt.iter().collect()
                } else {
                    good.clone()
                };
                let mut edge = CanonicalEdge {
                    a,
                    b,
                    rtt_p50_ms: median(obs.iter().map(|(_, s)| s.p50).collect()).unwrap_or(0),
                    rtt_p95_ms: median(obs.iter().map(|(_, s)| s.p95).collect()).unwrap_or(0),
                    jitter_ms: median(obs.iter().filter_map(|(_, s)| s.jitter).collect()),
                    loss_bps: median(obs.iter().filter_map(|(_, s)| s.loss).collect()),
                    block_prop_p50_ms: median(h.prop),
                    block_prop_p95_ms: median(h.prop_p95),
                    rtt_trimmed_mean_ms: (good.len() >= 5).then(|| {
                        let mut rtts: Vec<_> = good.iter().map(|(_, s)| u32::from(s.p50)).collect();
                        rtts.sort_unstable();
                        (rtts[1..rtts.len() - 1].iter().sum::<u32>() / (rtts.len() - 2) as u32)
                            as u16
                    }),
                    vote_latency_p50_ms: median(h.vote),
                    status: h.rtt.last().map_or(Evidence::Imputed, |(_, s)| s.status),
                    observed_epochs: h.rtt.len() as u8,
                    corroborated_epochs: good.len() as u8,
                    last_observed_epoch: h.rtt.last().map(|(epoch, _)| *epoch),
                };
                // A fresh inconsistent measurement cannot improve an edge using old evidence.
                if let Some((_, latest)) = h.rtt.last()
                    && latest.status != Evidence::Corroborated
                {
                    edge.rtt_p50_ms = edge.rtt_p50_ms.max(latest.p50);
                    edge.rtt_p95_ms = edge.rtt_p95_ms.max(latest.p95);
                }
                if edge.status == Evidence::Corroborated {
                    corroborated.insert((a, b), edge.rtt_p50_ms);
                    *peers.entry(a).or_default() += 1;
                    *peers.entry(b).or_default() += 1;
                }
                edges.push(edge);
            }
        }
        let mut rtts: Vec<_> = corroborated.values().copied().collect();
        rtts.sort_unstable();
        let p90 = rtts
            .get((rtts.len() * 9).div_ceil(10).saturating_sub(1))
            .copied()
            .unwrap_or(250);
        for e in edges.iter_mut().filter(|e| e.status == Evidence::Imputed) {
            let two_hop = active
                .iter()
                .filter_map(|&k| {
                    Some(
                        u32::from(*corroborated.get(&pair(e.a, k))?)
                            + u32::from(*corroborated.get(&pair(k, e.b))?),
                    )
                })
                .min();
            e.rtt_p50_ms = two_hop.map_or(p90, |v| v.min(500) as u16).max(1);
            e.rtt_p95_ms = e.rtt_p50_ms;
        }
        let nodes: Vec<_> = active
            .iter()
            .map(|&p| {
                let reports = by_node.get(&p).map_or(&[][..], Vec::as_slice);
                NodeSummary {
                    producer: p,
                    reported_epochs: reports.len() as u8,
                    last_report_epoch: reports.last().map(|r| r.epoch_id),
                    corroborated_peers: peers.get(&p).copied().unwrap_or(0),
                    asymmetry_strikes: strikes.get(&p).copied().unwrap_or(0),
                    triangle_anomaly: anomalies.contains(&p),
                    apply_p50_us: median(
                        reports
                            .iter()
                            .map(|r| r.self_metrics.apply_p50_us)
                            .filter(|&v| v != u32::MAX)
                            .collect(),
                    ),
                    apply_p99_us: median(
                        reports
                            .iter()
                            .map(|r| r.self_metrics.apply_p99_us)
                            .filter(|&v| v != u32::MAX)
                            .collect(),
                    ),
                    apply_max_us: median(
                        reports
                            .iter()
                            .map(|r| r.self_metrics.apply_max_us)
                            .filter(|&v| v != u32::MAX)
                            .collect(),
                    ),
                    peak_cpu_skew_x100: median(
                        reports
                            .iter()
                            .filter_map(|r| known(r.self_metrics.peak_cpu_skew_x100))
                            .collect(),
                    ),
                    vote_participation_bps: median(
                        reports
                            .iter()
                            .filter_map(|r| known(r.self_metrics.vote_participation_bps))
                            .collect(),
                    ),
                    head_lag_blocks: median(
                        reports
                            .iter()
                            .filter_map(|r| known(r.self_metrics.head_lag_blocks))
                            .collect(),
                    ),
                    missed_slots_epoch: median(
                        reports
                            .iter()
                            .filter_map(|r| known(r.self_metrics.missed_slots_epoch))
                            .collect(),
                    ),
                    active_peers: median(
                        reports
                            .iter()
                            .filter_map(|r| known(r.self_metrics.active_peers))
                            .collect(),
                    ),
                }
            })
            .collect();
        let covered_producers = nodes
            .iter()
            .filter(|n| n.corroborated_peers > 0 && !n.triangle_anomaly)
            .count();
        let coverage_bps = (covered_producers * 10_000 / nodes.len().max(1)) as u16;
        let fresh: BTreeSet<_> = edges
            .iter()
            .filter(|e| e.evidenced() && e.last_observed_epoch == Some(epoch_id))
            .flat_map(|e| [e.a, e.b])
            .filter(|p| !anomalies.contains(p))
            .collect();
        let fresh_coverage_bps = (fresh.len() * 10_000 / nodes.len().max(1)) as u16;
        let mut map = Self {
            chain_id,
            epoch_id,
            schedule_version,
            topology_digest: Checksum256::ZERO,
            nodes,
            edges,
            covered_producers,
            coverage_bps,
            fresh_coverage_bps,
        };
        map.topology_digest = map.digest()?;
        Ok(map)
    }

    fn digest(&self) -> Result<Checksum256> {
        let mut w = FcWriter::new();
        w.write_raw(b"antelope-topology-map-v1\0");
        self.chain_id.fc_encode(&mut w)?;
        self.epoch_id.fc_encode(&mut w)?;
        self.schedule_version.fc_encode(&mut w)?;
        w.write_varuint32(self.nodes.len() as u32);
        for n in &self.nodes {
            n.producer.fc_encode(&mut w)?;
            n.reported_epochs.fc_encode(&mut w)?;
            n.last_report_epoch.fc_encode(&mut w)?;
            n.corroborated_peers.fc_encode(&mut w)?;
            n.asymmetry_strikes.fc_encode(&mut w)?;
            n.triangle_anomaly.fc_encode(&mut w)?;
            n.apply_p50_us.fc_encode(&mut w)?;
            n.apply_p99_us.fc_encode(&mut w)?;
            n.apply_max_us.fc_encode(&mut w)?;
            n.peak_cpu_skew_x100.fc_encode(&mut w)?;
            n.vote_participation_bps.fc_encode(&mut w)?;
            n.head_lag_blocks.fc_encode(&mut w)?;
            n.missed_slots_epoch.fc_encode(&mut w)?;
            n.active_peers.fc_encode(&mut w)?;
        }
        w.write_varuint32(self.edges.len() as u32);
        for e in &self.edges {
            e.a.fc_encode(&mut w)?;
            e.b.fc_encode(&mut w)?;
            e.rtt_p50_ms.fc_encode(&mut w)?;
            e.rtt_p95_ms.fc_encode(&mut w)?;
            e.jitter_ms.fc_encode(&mut w)?;
            e.loss_bps.fc_encode(&mut w)?;
            e.block_prop_p50_ms.fc_encode(&mut w)?;
            e.block_prop_p95_ms.fc_encode(&mut w)?;
            e.rtt_trimmed_mean_ms.fc_encode(&mut w)?;
            e.vote_latency_p50_ms.fc_encode(&mut w)?;
            (e.status as u8).fc_encode(&mut w)?;
            e.observed_epochs.fc_encode(&mut w)?;
            e.corroborated_epochs.fc_encode(&mut w)?;
            e.last_observed_epoch.fc_encode(&mut w)?;
        }
        Ok(Checksum256(Sha256::digest(w.as_slice()).into()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TourMetrics {
    pub total_cost: u64,
    pub total_rtt_ms: u64,
    pub worst_p95_ms: u16,
    pub corroborated_hops: usize,
    pub hops: Vec<CanonicalEdge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorStatus {
    Disabled,
    InsufficientEvidence,
    UnsupportedSchedule,
    NoAlternative,
    HoldNoGain,
    HoldHysteresis,
    HoldCooldown,
    RevisedEpoch,
    StaleEpoch,
    Actionable,
}

/// Signed improvements relative to the current ring. A negative value denotes a regression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TourSavings {
    pub total_cost: i64,
    pub total_rtt_ms: i64,
    pub worst_p95_ms: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScheduleRecommendation {
    pub status: AdvisorStatus,
    pub topology_digest: Checksum256,
    pub epoch_id: u64,
    pub schedule_version: u32,
    pub coverage_bps: u16,
    pub fresh_coverage_bps: u16,
    pub current_ring: Vec<Name>,
    pub candidate_ring: Option<Vec<Name>>,
    pub current: Option<TourMetrics>,
    pub candidate: Option<TourMetrics>,
    pub savings: Option<TourSavings>,
    pub consecutive_epochs: u16,
    pub cooldown_remaining_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdvisorConfig {
    pub enabled: bool,
    pub min_improvement_bps: u16,
    pub min_abs_saving_ms: u64,
    pub hysteresis_epochs: u16,
    #[serde(rename = "schedule_cooldown_secs")]
    pub cooldown_secs: u64,
}

impl Default for AdvisorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_improvement_bps: 1_000,
            min_abs_saving_ms: 150,
            hysteresis_epochs: 6,
            cooldown_secs: 3_600,
        }
    }
}

#[derive(Default)]
pub struct ScheduleAdvisor {
    pub config: AdvisorConfig,
    chain_schedule: Option<(Checksum256, u32, Vec<Name>)>,
    last: Option<ScheduleRecommendation>,
    cooldown_since: Option<u64>,
}

fn handoff(e: &CanonicalEdge, block_interval_ms: u32) -> u64 {
    let excess = u64::from(e.rtt_p95_ms).saturating_sub(u64::from(block_interval_ms) / 2);
    u64::from(e.rtt_p50_ms)
        + u64::from(e.rtt_p95_ms.saturating_sub(e.rtt_p50_ms)) / 2
        + 2 * u64::from(e.loss_bps.unwrap_or(0))
        + excess * excess / 10
}

fn normalize(tour: &mut [usize]) {
    if let Some(pos) = tour.iter().position(|&p| p == 0) {
        tour.rotate_left(pos);
        if tour.len() >= 3 && tour[1] > tour[tour.len() - 1] {
            tour[1..].reverse();
        }
    }
}

fn tour_cost(tour: &[usize], cost: &[Vec<u64>]) -> u64 {
    (0..tour.len())
        .map(|i| cost[tour[i]][tour[(i + 1) % tour.len()]])
        .sum()
}

fn improve(tour: &mut Vec<usize>, cost: &[Vec<u64>]) {
    let n = tour.len();
    // A deterministic cap keeps even pathological 42-node matrices bounded.
    for _ in 0..n * 2 {
        let mut best_gain = 0;
        let mut reverse = None;
        for i in 0..n - 2 {
            for j in i + 2..n {
                if i == 0 && j == n - 1 {
                    continue;
                }
                let (a, b, c, d) = (tour[i], tour[i + 1], tour[j], tour[(j + 1) % n]);
                let gain = (cost[a][b] + cost[c][d]).saturating_sub(cost[a][c] + cost[b][d]);
                if gain > best_gain {
                    best_gain = gain;
                    reverse = Some((i + 1, j));
                }
            }
        }
        if let Some((i, j)) = reverse {
            tour[i..=j].reverse();
            continue;
        }
        let mut relocate = None;
        for i in 0..n {
            let (prev, node, next) = (tour[(i + n - 1) % n], tour[i], tour[(i + 1) % n]);
            for j in 0..n {
                let (l, r) = (tour[j], tour[(j + 1) % n]);
                if l == node || r == node {
                    continue;
                }
                let old = cost[prev][node] + cost[node][next] + cost[l][r];
                let new = cost[prev][next] + cost[l][node] + cost[node][r];
                let gain = old.saturating_sub(new);
                if gain > best_gain {
                    best_gain = gain;
                    relocate = Some((i, j));
                }
            }
        }
        let Some((i, j)) = relocate else {
            break;
        };
        let node = tour.remove(i);
        tour.insert(if i < j { j } else { j + 1 }, node);
    }
    normalize(tour);
}

fn solve(cost: &[Vec<u64>], current: &[usize]) -> Vec<usize> {
    let n = current.len();
    let mut best = current.to_vec();
    improve(&mut best, cost);
    let mut best_cost = tour_cost(&best, cost);
    for start in 0..n {
        let mut seen = vec![false; n];
        let mut tour = vec![start];
        seen[start] = true;
        while tour.len() < n {
            let prev = tour[tour.len() - 1];
            let next = (0..n)
                .filter(|&i| !seen[i])
                .min_by_key(|&i| (cost[prev][i], i))
                .expect("unvisited producer");
            seen[next] = true;
            tour.push(next);
        }
        improve(&mut tour, cost);
        let total = tour_cost(&tour, cost);
        if total < best_cost || (total == best_cost && tour < best) {
            best_cost = total;
            best = tour;
        }
    }
    best
}

fn metrics(ring: &[Name], edges: &BTreeMap<Pair, &CanonicalEdge>, block_ms: u32) -> TourMetrics {
    let hops: Vec<_> = (0..ring.len())
        .map(|i| (*edges[&pair(ring[i], ring[(i + 1) % ring.len()])]).clone())
        .collect();
    TourMetrics {
        total_cost: hops.iter().map(|e| handoff(e, block_ms)).sum(),
        total_rtt_ms: hops.iter().map(|e| u64::from(e.rtt_p50_ms)).sum(),
        worst_p95_ms: hops.iter().map(|e| e.rtt_p95_ms).max().unwrap_or(0),
        corroborated_hops: hops.iter().filter(|e| e.evidenced()).count(),
        hops,
    }
}

/// Every added or removed handoff needs bilateral evidence in the evaluated epoch
/// before its savings can count towards consecutive-epoch hysteresis. Shared hops
/// cancel in the comparison and can use the normal rolling window.
fn changes_observed(current: &TourMetrics, candidate: &TourMetrics, epoch: u64) -> bool {
    let old: BTreeSet<_> = current.hops.iter().map(|e| (e.a, e.b)).collect();
    let new: BTreeSet<_> = candidate.hops.iter().map(|e| (e.a, e.b)).collect();
    current
        .hops
        .iter()
        .filter(|e| !new.contains(&(e.a, e.b)))
        .chain(candidate.hops.iter().filter(|e| !old.contains(&(e.a, e.b))))
        .all(|e| e.last_observed_epoch == Some(epoch))
}

impl ScheduleAdvisor {
    /// Start observing complete epochs using the operator's advisory thresholds.
    pub fn new(config: AdvisorConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    /// Forget recommendations on replacement of the active authority schedule, even
    /// if a fork uses the same version and producer names with different signing keys.
    /// The cooldown starts at the closed graph epoch in which the change was observed.
    pub(crate) fn invalidate_schedule(&mut self, graph_epoch: u64, epoch_duration_secs: u32) {
        self.chain_schedule = None;
        self.last = None;
        self.cooldown_since = Some(graph_epoch.saturating_mul(u64::from(epoch_duration_secs)));
    }

    /// Compare measured handoffs without changing the schedule. Call once per completed
    /// epoch; repeated reads of the same evidence do not advance hysteresis.
    pub fn recommend(
        &mut self,
        map: &TopologyMap,
        current: &[Name],
        block_interval_ms: u32,
        epoch_duration_secs: u32,
    ) -> Result<ScheduleRecommendation> {
        ensure!(
            block_interval_ms > 0 && epoch_duration_secs > 0,
            "block and epoch durations must be positive"
        );
        let names: Vec<_> = map.nodes.iter().map(|n| n.producer).collect();
        let mut sorted = current.to_vec();
        sorted.sort_unstable();
        ensure!(
            sorted == names,
            "current schedule must contain the map's exact producer set"
        );
        let now = map.epoch_id.saturating_mul(u64::from(epoch_duration_secs));
        let context = (map.chain_id, map.schedule_version, current.to_vec());
        let mut result = ScheduleRecommendation {
            status: AdvisorStatus::InsufficientEvidence,
            topology_digest: map.topology_digest,
            epoch_id: map.epoch_id,
            schedule_version: map.schedule_version,
            coverage_bps: map.coverage_bps,
            fresh_coverage_bps: map.fresh_coverage_bps,
            current_ring: current.to_vec(),
            candidate_ring: None,
            current: None,
            candidate: None,
            savings: None,
            consecutive_epochs: 0,
            cooldown_remaining_secs: 0,
        };
        if !self.config.enabled {
            self.last = None;
            result.status = AdvisorStatus::Disabled;
            return Ok(result);
        }
        if self
            .chain_schedule
            .as_ref()
            .is_some_and(|c| c.0 == map.chain_id)
            && self
                .last
                .as_ref()
                .is_some_and(|last| last.epoch_id > map.epoch_id)
        {
            result.status = AdvisorStatus::StaleEpoch;
            return Ok(result);
        }
        if self.chain_schedule.as_ref() != Some(&context) {
            if let Some((previous_chain, _, _)) = &self.chain_schedule {
                self.cooldown_since = (*previous_chain == map.chain_id).then_some(now);
            }
            self.chain_schedule = Some(context);
            self.last = None;
        }
        if let Some(last) = &self.last
            && last.epoch_id == map.epoch_id
        {
            if last.topology_digest == map.topology_digest {
                return Ok(last.clone());
            }
            result.status = AdvisorStatus::RevisedEpoch;
            self.last = Some(result.clone());
            return Ok(result);
        }
        if current.len() > MAX_ADVISOR_PRODUCERS {
            result.status = AdvisorStatus::UnsupportedSchedule;
        } else if (1..=3).contains(&current.len()) {
            // All cyclic orders through up to three nodes are equivalent for symmetric costs.
            result.status = AdvisorStatus::NoAlternative;
        } else if current.len() >= 4 && map.coverage_bps >= 7_500 {
            let indices: BTreeMap<_, _> = names.iter().enumerate().map(|(i, &n)| (n, i)).collect();
            let edges: BTreeMap<_, _> = map.edges.iter().map(|e| ((e.a, e.b), e)).collect();
            let mut cost = vec![vec![0; names.len()]; names.len()];
            for e in &map.edges {
                let (i, j) = (indices[&e.a], indices[&e.b]);
                // Search measured tours first. One unknown handoff costs more than
                // even 42 maximum u16-based measured handoffs combined. Estimated
                // RTTs remain visible on the map but cannot displace an evidenced tour.
                let missing = if e.evidenced() { 0 } else { 1u64 << 40 };
                cost[i][j] = handoff(e, block_interval_ms) + missing;
                cost[j][i] = cost[i][j];
            }
            let current_indices: Vec<_> = current.iter().map(|n| indices[n]).collect();
            let ring: Vec<_> = solve(&cost, &current_indices)
                .into_iter()
                .map(|i| names[i])
                .collect();
            let before = metrics(current, &edges, block_interval_ms);
            let after = metrics(&ring, &edges, block_interval_ms);
            let full_evidence = before.corroborated_hops == names.len()
                && after.corroborated_hops == names.len()
                && map.nodes.iter().all(|n| !n.triangle_anomaly)
                && map.fresh_coverage_bps >= 7_500
                && changes_observed(&before, &after, map.epoch_id);
            if full_evidence {
                result.savings = Some(TourSavings {
                    // Both rings have at most 42 hops with 16-bit input metrics.
                    total_cost: before.total_cost as i64 - after.total_cost as i64,
                    total_rtt_ms: before.total_rtt_ms as i64 - after.total_rtt_ms as i64,
                    worst_p95_ms: i32::from(before.worst_p95_ms) - i32::from(after.worst_p95_ms),
                });
                let cheaper = before.total_cost > after.total_cost
                    && (before.total_cost - after.total_cost) * 10_000
                        >= before.total_cost * u64::from(self.config.min_improvement_bps)
                    && before
                        .total_rtt_ms
                        .checked_sub(after.total_rtt_ms)
                        .is_some_and(|saving| saving >= self.config.min_abs_saving_ms);
                let safer = u32::from(before.worst_p95_ms) > block_interval_ms / 2
                    && before.worst_p95_ms.saturating_sub(after.worst_p95_ms) >= 25
                    && after.total_rtt_ms <= before.total_rtt_ms;
                result.status = AdvisorStatus::HoldNoGain;
                if cheaper || safer {
                    let prior_epochs = self
                        .last
                        .as_ref()
                        .filter(|r| {
                            r.epoch_id.checked_add(1) == Some(map.epoch_id)
                                && r.candidate_ring.as_ref() == Some(&ring)
                        })
                        .map_or(0, |r| r.consecutive_epochs);
                    result.consecutive_epochs = prior_epochs.saturating_add(1);
                    result.cooldown_remaining_secs = self.cooldown_since.map_or(0, |t| {
                        self.config
                            .cooldown_secs
                            .saturating_sub(now.saturating_sub(t))
                    });
                    result.status =
                        if result.consecutive_epochs < self.config.hysteresis_epochs.max(1) {
                            AdvisorStatus::HoldHysteresis
                        } else if result.cooldown_remaining_secs > 0 {
                            AdvisorStatus::HoldCooldown
                        } else {
                            self.cooldown_since = Some(now);
                            AdvisorStatus::Actionable
                        };
                }
                result.candidate_ring = Some(ring);
            }
            result.current = Some(before);
            if full_evidence {
                result.candidate = Some(after);
            }
        }
        self.last = Some(result.clone());
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::super::wire::NodeSelfMetrics;
    use super::*;

    const CHAIN: Checksum256 = Checksum256([7; 32]);
    const VERSION: u32 = 9;

    fn schedule(n: u64) -> Vec<Name> {
        (1..=n).map(Name).collect()
    }

    fn reports(
        names: &[Name],
        epoch: u64,
        latency: impl Fn(Name, Name) -> Option<u16>,
    ) -> Vec<TopologyReportBody> {
        names
            .iter()
            .map(|&src| TopologyReportBody {
                version: 1,
                chain_id_prefix: [7; 8],
                reporter: src,
                epoch_id: epoch,
                seq: epoch + 1,
                timestamp_ms: epoch * 120_000,
                schedule_version: VERSION,
                self_metrics: NodeSelfMetrics::default(),
                edges: names
                    .iter()
                    .filter(|&&dst| dst != src)
                    .filter_map(|&dst| {
                        let ms = latency(src, dst)?;
                        Some(PeerEdgeMetric {
                            peer_producer: dst,
                            rtt_p50_ms: ms,
                            rtt_p95_ms: ms,
                            jitter_ms: 0,
                            loss_bps: 0,
                            flags_and_samples: PeerEdgeMetric::DIRECT_P2P_PEER | 5,
                            ..Default::default()
                        })
                    })
                    .collect(),
            })
            .collect()
    }

    fn map(names: &[Name], epoch: u64, data: &[TopologyReportBody]) -> TopologyMap {
        TopologyMap::build(CHAIN, epoch, VERSION, names, data).unwrap()
    }

    fn edge(m: &TopologyMap, a: Name, b: Name) -> &CanonicalEdge {
        m.edges.iter().find(|e| (e.a, e.b) == pair(a, b)).unwrap()
    }

    #[test]
    fn canonical_fc_snapshot_matches_an_independent_integer_encoding() {
        let names = schedule(2);
        let mut both = reports(&names, 42, |_, _| Some(35));
        for r in &mut both {
            r.self_metrics = NodeSelfMetrics {
                apply_p50_us: 1,
                apply_p99_us: 2,
                apply_max_us: 3,
                peak_cpu_skew_x100: UNKNOWN,
                vote_participation_bps: UNKNOWN,
                head_lag_blocks: UNKNOWN,
                missed_slots_epoch: UNKNOWN,
                active_peers: 3,
                reserved: 0,
            };
        }
        // SHA-256 of the 203-byte domain-separated FC preimage, independently packed
        // with little-endian integers, varuint vector lengths and byte option tags.
        assert_eq!(
            map(&names, 42, &both).topology_digest.to_string(),
            "07f99f8195e0a89d0b96b237e7b733ad5ae9ef16b0edce08e868033e1641ff6d"
        );
    }

    #[test]
    fn advisor_configuration_preserves_rfc_defaults_and_rejects_unknown_fields() {
        let expected = AdvisorConfig {
            cooldown_secs: 7200,
            ..AdvisorConfig::default()
        };
        let parsed: AdvisorConfig = toml::from_str("schedule_cooldown_secs = 7200").unwrap();
        assert_eq!(parsed, expected);
        assert!(toml::from_str::<AdvisorConfig>("schedule_cooldown_sec = 2").is_err());
        assert_eq!(ScheduleAdvisor::new(parsed).config, expected);
    }

    #[test]
    fn lower_median_digest_and_sequence_selection_are_order_independent() {
        let names = schedule(2);
        let mut data = Vec::new();
        for (epoch, ms) in [(10, 13), (11, 21), (12, 8), (13, 160), (14, 15)] {
            data.extend(reports(&names, epoch, |_, _| Some(ms)));
        }
        // A report outside the window and an older replacement cannot affect the result.
        let mut stale = reports(&names, 8, |_, _| Some(1));
        stale[0].epoch_id = 14;
        data.extend(stale);
        let m = map(&names, 14, &data);
        assert_eq!(
            (m.edges[0].rtt_p50_ms, m.edges[0].rtt_trimmed_mean_ms),
            (15, Some(16))
        );
        assert_eq!(m.coverage_bps, 10_000);
        data.reverse();
        assert_eq!(
            map(&[names[1], names[0]], 14, &data).topology_digest,
            m.topology_digest
        );
        let even = map(&names, 13, &data);
        assert_eq!(even.edges[0].rtt_p50_ms, 13);
        let mut other_chain = data.clone();
        for r in &mut other_chain {
            r.chain_id_prefix = [2; 8];
        }
        assert_eq!(map(&names, 14, &other_chain).coverage_bps, 0);

        let mut conflicting = reports(&names, 14, |_, _| Some(20));
        let mut equivocation = conflicting[0].clone();
        equivocation.edges[0].rtt_p50_ms = 1;
        conflicting.push(equivocation);
        let a = map(&names, 14, &conflicting);
        conflicting.reverse();
        assert_eq!(
            map(&names, 14, &conflicting).topology_digest,
            a.topology_digest
        );
        assert_eq!(a.edges[0].status, Evidence::Unilateral);
    }

    #[test]
    fn sparse_unilateral_missing_and_asymmetric_evidence_are_distinct() {
        let n = schedule(5);
        let mut data = reports(&n, 7, |a, b| match (a.0, b.0) {
            (1, 2) | (2, 1) => Some(40),
            (2, 3) | (3, 2) => Some(50),
            (3, 4) => Some(80),
            (1, 5) => Some(1),
            (5, 1) => Some(220),
            _ => None,
        });
        // An end-to-end observation still belongs in the graph, but cannot supply direct RTT.
        data[0].edges.push(PeerEdgeMetric {
            peer_producer: n[2],
            flags_and_samples: 6,
            block_prop_p50_ms: 74,
            rtt_p50_ms: 1,
            rtt_p95_ms: 1,
            ..Default::default()
        });
        let m = map(&n, 7, &data);
        let unknown = edge(&m, n[0], n[2]);
        assert_eq!(
            (
                unknown.status,
                unknown.rtt_p50_ms,
                unknown.block_prop_p50_ms
            ),
            (Evidence::Imputed, 90, Some(74))
        );
        let unilateral = edge(&m, n[2], n[3]);
        assert_eq!(
            (unilateral.status, unilateral.rtt_p50_ms),
            (Evidence::Unilateral, 100)
        );
        let asym = edge(&m, n[0], n[4]);
        assert_eq!(
            (asym.status, asym.rtt_p50_ms),
            (Evidence::AsymmetricOutlier, 220)
        );
        assert_eq!(m.nodes[0].asymmetry_strikes, 1);
        let mut advisor = ScheduleAdvisor::default();
        let result = advisor.recommend(&m, &n, 200, 120).unwrap();
        assert_eq!(result.status, AdvisorStatus::InsufficientEvidence);
        assert!(result.candidate_ring.is_none());
        let empty = map(&n, 7, &[]);
        assert!(
            empty.edges.iter().all(|e| e.status == Evidence::Imputed
                && e.rtt_p50_ms == 250
                && e.loss_bps.is_none())
        );
    }

    #[test]
    fn two_colluding_short_claims_do_not_outrank_corroborated_triangle_witnesses() {
        let names = schedule(8);
        let positions = [0u16, 100, 10, 15, 20, 25, 30, 35];
        let data = reports(&names, 10, |a, b| {
            Some(if pair(a, b) == (Name(1), Name(2)) {
                1
            } else {
                positions[a.0 as usize - 1].abs_diff(positions[b.0 as usize - 1])
            })
        });
        let m = map(&names, 10, &data);
        let e = edge(&m, Name(1), Name(2));
        assert_eq!(e.status, Evidence::TriangleOutlier);
        assert!(e.rtt_p50_ms >= 60);
        let mut advisor = ScheduleAdvisor::default();
        assert_eq!(
            advisor.recommend(&m, &names, 200, 120).unwrap().status,
            AdvisorStatus::InsufficientEvidence
        );
    }

    #[test]
    fn repeatable_two_region_simulation_requires_six_distinct_epochs_and_cools_down() {
        let names = schedule(6);
        let current = [Name(1), Name(4), Name(2), Name(5), Name(3), Name(6)];
        let mut advisor = ScheduleAdvisor::default();
        for epoch in 10..=16 {
            let data = reports(&names, epoch, |a, b| {
                Some(if (a.0 <= 3) == (b.0 <= 3) { 10 } else { 100 })
            });
            let m = map(&names, epoch, &data);
            let rec = advisor.recommend(&m, &current, 200, 120).unwrap();
            assert_eq!(advisor.recommend(&m, &current, 200, 120).unwrap(), rec);
            assert_eq!(rec.current.as_ref().unwrap().total_rtt_ms, 600);
            assert_eq!(rec.candidate.as_ref().unwrap().total_rtt_ms, 240);
            assert_eq!(rec.savings.as_ref().unwrap().total_rtt_ms, 360);
            let ring = rec.candidate_ring.as_ref().unwrap();
            assert_eq!(ring[0], Name(1));
            assert!(ring[1] < ring[ring.len() - 1]);
            assert_eq!(rec.consecutive_epochs, epoch as u16 - 9);
            let status = match epoch {
                10..=14 => AdvisorStatus::HoldHysteresis,
                15 => AdvisorStatus::Actionable,
                _ => AdvisorStatus::HoldCooldown,
            };
            assert_eq!(rec.status, status);
            if epoch == 16 {
                assert_eq!(rec.cooldown_remaining_secs, 3480);
            }
        }
    }

    #[test]
    fn schedule_changes_restart_hysteresis_and_time_cooldown_from_the_observed_epoch() {
        let current = [Name(1), Name(4), Name(2), Name(5), Name(3), Name(6)];
        let build_map = |epoch, version| {
            let mut data = reports(&current, epoch, |a, b| {
                Some(if (a.0 <= 3) == (b.0 <= 3) { 10 } else { 100 })
            });
            for report in &mut data {
                report.schedule_version = version;
            }
            TopologyMap::build(CHAIN, epoch, version, &current, &data).unwrap()
        };
        let mut advisor = ScheduleAdvisor::new(AdvisorConfig {
            hysteresis_epochs: 2,
            cooldown_secs: 360,
            ..Default::default()
        });
        let evaluate = |advisor: &mut ScheduleAdvisor, epoch, version| {
            advisor
                .recommend(&build_map(epoch, version), &current, 200, 120)
                .unwrap()
        };
        assert_eq!(evaluate(&mut advisor, 10, VERSION).consecutive_epochs, 1);
        assert_eq!(
            evaluate(&mut advisor, 11, VERSION).status,
            AdvisorStatus::Actionable
        );

        // The next version arrives during epoch 12. Its first map is delayed to 13.
        advisor.invalidate_schedule(12, 120);
        let changed = evaluate(&mut advisor, 13, VERSION + 1);
        assert_eq!(
            (changed.consecutive_epochs, changed.cooldown_remaining_secs),
            (1, 240)
        );
        assert_eq!(
            evaluate(&mut advisor, 14, VERSION + 1).status,
            AdvisorStatus::HoldCooldown
        );

        // A fork first returns to the previous version and then rotates only its
        // keys. Both changes invalidate the history, even within the same epoch
        // and even when the graph digest stays identical after key rotation.
        advisor.invalidate_schedule(14, 120);
        let reverted = evaluate(&mut advisor, 14, VERSION);
        assert_eq!(
            (
                reverted.consecutive_epochs,
                reverted.cooldown_remaining_secs
            ),
            (1, 360)
        );
        let prior_keys = evaluate(&mut advisor, 15, VERSION);
        assert_eq!(prior_keys.consecutive_epochs, 2);
        advisor.invalidate_schedule(15, 120);
        let new_keys = evaluate(&mut advisor, 15, VERSION);
        assert_eq!(prior_keys.topology_digest, new_keys.topology_digest);
        assert_eq!(
            (
                new_keys.consecutive_epochs,
                new_keys.cooldown_remaining_secs
            ),
            (1, 360)
        );
        assert_eq!(new_keys.status, AdvisorStatus::HoldHysteresis);
        assert_eq!(
            evaluate(&mut advisor, 16, VERSION).status,
            AdvisorStatus::HoldCooldown
        );
        assert_eq!(evaluate(&mut advisor, 18, VERSION).consecutive_epochs, 1);
        assert_eq!(
            evaluate(&mut advisor, 19, VERSION).status,
            AdvisorStatus::Actionable
        );

        // A caller that only knows the version still detects a version change.
        let changed = evaluate(&mut advisor, 20, VERSION + 1);
        assert_eq!(
            (changed.consecutive_epochs, changed.cooldown_remaining_secs),
            (1, 360)
        );
    }

    #[test]
    fn skipped_epoch_uniform_weights_and_incomplete_cycle_cannot_trigger_action() {
        let n = schedule(6);
        let current = [Name(1), Name(4), Name(2), Name(5), Name(3), Name(6)];
        let mut advisor = ScheduleAdvisor::default();
        for epoch in [1, 2, 4] {
            let data = reports(&n, epoch, |a, b| {
                Some(if (a.0 <= 3) == (b.0 <= 3) { 10 } else { 100 })
            });
            let rec = advisor
                .recommend(&map(&n, epoch, &data), &current, 200, 120)
                .unwrap();
            assert_eq!(rec.consecutive_epochs, if epoch == 2 { 2 } else { 1 });
        }
        let uniform = map(&n, 5, &reports(&n, 5, |_, _| Some(20)));
        let held = advisor.recommend(&uniform, &current, 200, 120).unwrap();
        assert_eq!(held.status, AdvisorStatus::HoldNoGain);
        assert_eq!(held.candidate_ring, Some(n.clone()));
        let partial = map(
            &n,
            6,
            &reports(&n, 6, |a, b| {
                (pair(a, b) != (Name(1), Name(4))).then_some(20)
            }),
        );
        assert_eq!(partial.coverage_bps, 10_000);
        let res = advisor.recommend(&partial, &current, 200, 120).unwrap();
        assert_eq!(res.status, AdvisorStatus::InsufficientEvidence);
        assert!(res.candidate_ring.is_none());
        advisor.config.enabled = false;
        assert_eq!(
            advisor
                .recommend(&partial, &current, 200, 120)
                .unwrap()
                .status,
            AdvisorStatus::Disabled
        );
    }
    #[test]
    fn unknown_local_measurements_are_null_and_measured_zero_is_retained() {
        let names = schedule(2);
        let mut data = reports(&names, 5, |_, _| Some(1));
        data[0].self_metrics.apply_p50_us = u32::MAX;
        data[0].self_metrics.apply_p99_us = u32::MAX;
        data[0].self_metrics.apply_max_us = u32::MAX;
        data[0].self_metrics.peak_cpu_skew_x100 = u16::MAX;
        data[0].self_metrics.head_lag_blocks = u16::MAX;
        data[0].self_metrics.missed_slots_epoch = u16::MAX;
        data[0].self_metrics.active_peers = 0;
        let m = map(&names, 5, &data);
        let summary = &m.nodes[0];
        assert_eq!(summary.apply_p50_us, None);
        assert_eq!(summary.apply_p99_us, None);
        assert_eq!(summary.apply_max_us, None);
        assert_eq!(summary.peak_cpu_skew_x100, None);
        assert_eq!(summary.head_lag_blocks, None);
        assert_eq!(summary.missed_slots_epoch, None);
        assert_eq!(summary.active_peers, Some(0));
    }

    #[test]
    fn bounded_21_and_42_producer_simulations_have_the_same_three_region_optimum() {
        for count in [21, 42] {
            let names = schedule(count);
            let mut data = reports(&names, 40, |a, b| {
                Some(if a.0 % 3 == b.0 % 3 { 6 } else { 110 })
            });
            let one = map(&names, 40, &data);
            let expected = ScheduleAdvisor::default()
                .recommend(&one, &names, 200, 120)
                .unwrap();
            assert_eq!(expected.current.as_ref().unwrap().total_rtt_ms, count * 110);
            assert_eq!(
                expected.candidate.as_ref().unwrap().total_rtt_ms,
                3 * 110 + (count - 3) * 6
            );
            data.rotate_left(5);
            data.reverse();
            let mut reversed = names.clone();
            reversed.reverse();
            let two = map(&reversed, 40, &data);
            assert_eq!(two.topology_digest, one.topology_digest);
            assert_eq!(
                ScheduleAdvisor::default()
                    .recommend(&two, &names, 200, 120)
                    .unwrap(),
                expected
            );
        }
    }
    #[test]
    fn empty_fresh_reports_and_stale_changed_handoffs_cannot_extend_a_streak() {
        let n = schedule(6);
        let current = [Name(1), Name(4), Name(2), Name(5), Name(3), Name(6)];
        let regional = |a: Name, b: Name| Some(if (a.0 <= 3) == (b.0 <= 3) { 10 } else { 100 });
        let old = reports(&n, 10, regional);
        let mut advisor = ScheduleAdvisor::default();
        let first = advisor
            .recommend(&map(&n, 10, &old), &current, 200, 120)
            .unwrap();
        assert_eq!(first.consecutive_epochs, 1);
        let mut data = old.clone();
        data.extend(reports(&n, 11, |_, _| None));
        let stale = map(&n, 11, &data);
        assert_eq!((stale.coverage_bps, stale.fresh_coverage_bps), (10_000, 0));
        let no_samples = advisor.recommend(&stale, &current, 200, 120).unwrap();
        assert_eq!(
            (no_samples.status, no_samples.consecutive_epochs),
            (AdvisorStatus::InsufficientEvidence, 0)
        );

        let mut data = old;
        // 1–4 is removed by the optimum. Every producer has fresh reciprocal
        // samples on some links, but the claimed saving here still relies on epoch 10.
        data.extend(reports(&n, 12, |a, b| {
            if pair(a, b) == (Name(1), Name(4)) {
                None
            } else {
                regional(a, b)
            }
        }));
        let partial = map(&n, 12, &data);
        assert_eq!(partial.fresh_coverage_bps, 10_000);
        let rec = advisor.recommend(&partial, &current, 200, 120).unwrap();
        assert_eq!(rec.status, AdvisorStatus::InsufficientEvidence);
        assert!(rec.savings.is_none());
    }

    #[test]
    fn reciprocal_tail_caps_both_percentiles_when_the_midpoint_exceeds_it() {
        let n = schedule(2);
        let data = reports(&n, 21, |a, _| Some(if a == Name(1) { 98 } else { 114 }));
        let m = map(&n, 21, &data);
        let e = &m.edges[0];
        assert_eq!(e.status, Evidence::Corroborated);
        assert_eq!((e.rtt_p50_ms, e.rtt_p95_ms), (98, 98));
    }

    #[test]
    fn tail_and_loss_require_bilateral_support_even_with_fresh_matching_medians() {
        let names = schedule(4);
        let samples = |epoch, tail: (u16, u16), loss: (u16, u16)| {
            let mut data = reports(&names, epoch, |_, _| Some(80));
            for r in &mut data {
                for e in &mut r.edges {
                    if pair(r.reporter, e.peer_producer) == (Name(1), Name(2)) {
                        (e.rtt_p95_ms, e.loss_bps) = if r.reporter == Name(1) {
                            (tail.0, loss.0)
                        } else {
                            (tail.1, loss.1)
                        };
                    }
                }
            }
            data
        };
        let recommend = |graph: &TopologyMap, min_abs_saving_ms| {
            ScheduleAdvisor::new(AdvisorConfig {
                hysteresis_epochs: 1,
                min_abs_saving_ms,
                ..Default::default()
            })
            .recommend(graph, &names, 200, 120)
            .unwrap()
        };
        for (tail, loss) in [((250, 80), (0, 0)), ((80, 80), (0, 2000))] {
            // Repetition cannot turn a single reporter's claim into reciprocal evidence.
            let mut data = samples(20, (80, 80), (0, 0));
            data.extend(samples(21, tail, loss));
            data.extend(samples(22, tail, loss));
            let graph = map(&names, 22, &data);
            assert_eq!(graph.fresh_coverage_bps, 10_000);
            assert_eq!(
                edge(&graph, Name(1), Name(2)).status,
                Evidence::AsymmetricOutlier
            );
            assert!(graph.nodes.iter().all(|n| n.asymmetry_strikes == 0));
            let rec = recommend(&graph, 0);
            assert_eq!(rec.status, AdvisorStatus::InsufficientEvidence);
            assert!(rec.candidate_ring.is_none());
        }
        // Default gain rules require both sides to support a tail beyond the 100 ms threshold.
        for (tails, expected) in [
            ((120, 100), AdvisorStatus::HoldNoGain),
            ((250, 240), AdvisorStatus::Actionable),
        ] {
            let graph = map(&names, 22, &samples(22, tails, (0, 0)));
            assert_eq!(edge(&graph, Name(1), Name(2)).rtt_p95_ms, tails.1);
            assert_eq!(recommend(&graph, 150).status, expected);
        }
    }

    #[test]
    fn unsupported_shortcut_cannot_displace_a_fully_measured_improvement() {
        let n = schedule(6);
        let current = [Name(1), Name(4), Name(2), Name(5), Name(3), Name(6)];
        let data = reports(&n, 4, |a, b| match (a.0, b.0) {
            (1, 3) => Some(1),
            (3, 1) => None,
            _ => Some(if (a.0 <= 3) == (b.0 <= 3) { 60 } else { 160 }),
        });
        let m = map(&n, 4, &data);
        assert_eq!(edge(&m, Name(1), Name(3)).status, Evidence::Unilateral);
        let rec = ScheduleAdvisor::default()
            .recommend(&m, &current, 200, 120)
            .unwrap();
        assert_eq!(rec.status, AdvisorStatus::HoldHysteresis);
        assert_eq!(rec.savings.unwrap().total_rtt_ms, 400);
        assert!(
            rec.candidate
                .unwrap()
                .hops
                .iter()
                .all(CanonicalEdge::evidenced)
        );
    }

    #[test]
    fn zero_absolute_savings_threshold_still_rejects_a_net_rtt_regression() {
        let n = schedule(4);
        let mut data = reports(&n, 6, |a, b| {
            Some(if a.0.abs_diff(b.0) == 2 { 30 } else { 20 })
        });
        for r in &mut data {
            for e in &mut r.edges {
                if matches!(
                    pair(r.reporter, e.peer_producer),
                    (Name(1), Name(2)) | (Name(3), Name(4))
                ) {
                    e.loss_bps = 100;
                }
            }
        }
        let mut advisor = ScheduleAdvisor::new(AdvisorConfig {
            min_improvement_bps: 0,
            min_abs_saving_ms: 0,
            hysteresis_epochs: 1,
            ..Default::default()
        });
        let recommendation = advisor.recommend(&map(&n, 6, &data), &n, 500, 120).unwrap();
        let savings = recommendation.savings.unwrap();
        assert!(savings.total_cost > 0 && savings.total_rtt_ms < 0);
        assert_eq!(recommendation.status, AdvisorStatus::HoldNoGain);
    }
}

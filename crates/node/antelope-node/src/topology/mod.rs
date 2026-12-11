//! Opt-in, off-chain telemetry for existing P2P sessions.

pub(crate) mod graph;
pub(crate) mod wire;

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_crypto::BlockSigner;
use antelope_primitives::{Checksum256, Name, ProducerAuthoritySchedule};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::monitor::TelemetryHub;
use crate::p2p_server::TopologyTransport;
pub use graph::AdvisorConfig;
use graph::{ScheduleAdvisor, TopologyMap};
use wire::{
    NodeSelfMetrics, PeerEdgeMetric, TopologyReportBody, TopologySignerAuth,
    WireSignedTopologyReport,
};

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportSigner {
    #[default]
    None,
    ProducerBlockKey,
}

/// Local endpoints in peer_labels are used only to attribute measurements.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TopologyConfig {
    pub enabled: bool,
    pub epoch_duration_secs: u32,
    pub gossip_ttl: u8,
    pub sign_with: ReportSigner,
    pub reporter: Option<Name>,
    pub schedule_optimizer: AdvisorConfig,
    pub peer_labels: BTreeMap<String, Name>,
}

impl Default for TopologyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            epoch_duration_secs: 120,
            gossip_ttl: 6,
            sign_with: ReportSigner::None,
            reporter: None,
            schedule_optimizer: AdvisorConfig::default(),
            peer_labels: BTreeMap::new(),
        }
    }
}

impl TopologyConfig {
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            (60..=300).contains(&self.epoch_duration_secs),
            "topology.epoch_duration_secs must be 60..=300"
        );
        ensure!(
            (1..=wire::MAX_TOPOLOGY_TTL).contains(&self.gossip_ttl),
            "topology.gossip_ttl must be 1..=8"
        );
        ensure!(
            self.sign_with == ReportSigner::None || self.reporter.is_some_and(|n| n.as_u64() != 0),
            "topology producer_block_key requires an explicit reporter account"
        );
        ensure!(
            self.peer_labels.len() <= 256
                && self
                    .peer_labels
                    .iter()
                    .all(|(peer, name)| !peer.trim().is_empty() && name.as_u64() != 0),
            "invalid topology.peer_labels"
        );
        ensure!(
            self.schedule_optimizer.min_improvement_bps <= 10_000
                && self.schedule_optimizer.hysteresis_epochs >= 1,
            "topology.schedule_optimizer requires min_improvement_bps <= 10000 and hysteresis_epochs >= 1"
        );
        Ok(())
    }
}

const SAMPLE_LIMIT: usize = 128;
const HISTORY_EPOCHS: u64 = 5;

#[derive(Default)]
struct Samples {
    rtt: VecDeque<u16>,
    lag: VecDeque<u16>,
    jitter_us: u64,
    last_rtt_us: Option<u64>,
    outcomes: VecDeque<bool>,
}

fn push<T>(window: &mut VecDeque<T>, value: T) {
    push_bounded(window, value, SAMPLE_LIMIT);
}

fn push_bounded<T>(window: &mut VecDeque<T>, value: T, limit: usize) {
    if window.len() == limit {
        window.pop_front();
    }
    window.push_back(value);
}

fn quantile<T: Copy + Ord>(window: &VecDeque<T>, pct: usize) -> Option<T> {
    let mut values: Vec<_> = window.iter().copied().collect();
    values.sort_unstable();
    values
        .get((values.len() * pct).div_ceil(100).saturating_sub(1))
        .copied()
}

fn milliseconds(us: u64) -> u16 {
    (us.saturating_add(500) / 1000).min(u64::from(u16::MAX - 1)) as u16
}

#[derive(Default)]
struct Measurements {
    epoch: u64,
    edges: BTreeMap<Name, Samples>,
    recent: VecDeque<Checksum256>,
    apply: VecDeque<u32>,
    peak_cpu_skew: Option<u16>,
    max_apply_us: Option<u32>,
}

impl Measurements {
    fn advance(&mut self, epoch: u64) {
        if self.epoch != epoch {
            *self = Self {
                epoch,
                ..Default::default()
            };
        }
    }

    fn edges(&self, reporter: Name) -> Vec<PeerEdgeMetric> {
        self.edges
            .iter()
            .filter(|(peer, _)| **peer != reporter)
            .map(|(&peer, s)| {
                let direct = if s.outcomes.is_empty() {
                    0
                } else {
                    PeerEdgeMetric::DIRECT_P2P_PEER
                };
                PeerEdgeMetric {
                    peer_producer: peer,
                    rtt_p50_ms: quantile(&s.rtt, 50).unwrap_or(u16::MAX),
                    rtt_p95_ms: quantile(&s.rtt, 95).unwrap_or(u16::MAX),
                    jitter_ms: if s.rtt.len() > 1 {
                        milliseconds(s.jitter_us)
                    } else {
                        u16::MAX
                    },
                    loss_bps: if s.outcomes.is_empty() {
                        0
                    } else {
                        (s.outcomes.iter().filter(|&&ok| !ok).count() * 10000 / s.outcomes.len())
                            as u16
                    },
                    block_prop_p50_ms: quantile(&s.lag, 50).unwrap_or(u16::MAX),
                    block_prop_p95_ms: quantile(&s.lag, 95).unwrap_or(u16::MAX),
                    vote_latency_p50_ms: u16::MAX,
                    flags_and_samples: direct | (s.outcomes.len().max(s.lag.len()) as u16),
                }
            })
            .take(wire::MAX_TOPOLOGY_EDGES)
            .collect()
    }
}

type Relay = (Option<u64>, Arc<WireSignedTopologyReport>);
type Received = (u64, WireSignedTopologyReport);

pub(crate) struct TopologyService {
    cfg: TopologyConfig,
    chain: Checksum256,
    telemetry: Weak<TelemetryHub>,
    block_ms: u32,
    schedule: RwLock<Option<Arc<ProducerAuthoritySchedule>>>,
    samples: Mutex<Measurements>,
    ingress: mpsc::SyncSender<Received>,
    relay: broadcast::Sender<Relay>,
    published: RwLock<Arc<Value>>,
    accepted: AtomicU64,
    dropped: AtomicU64,
    rejected: AtomicU64,
}

impl std::fmt::Debug for TopologyService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TopologyService")
            .field("chain", &self.chain)
            .finish_non_exhaustive()
    }
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl TopologyService {
    pub(crate) fn start(
        cfg: TopologyConfig,
        chain: Checksum256,
        block_ms: u64,
        signer: Arc<dyn BlockSigner>,
        telemetry: Weak<TelemetryHub>,
    ) -> Result<Arc<Self>> {
        cfg.validate()?;
        let (ingress, rx) = mpsc::sync_channel(128);
        let signer = (cfg.sign_with == ReportSigner::ProducerBlockKey).then_some(signer);
        let service = Arc::new(Self {
            telemetry,
            cfg,
            chain,
            block_ms: block_ms.try_into()?,
            schedule: Default::default(),
            samples: Default::default(),
            ingress,
            relay: broadcast::channel(64).0,
            published: RwLock::new(Arc::new(
                json!({"enabled":true,"status":"awaiting_schedule"}),
            )),
            accepted: Default::default(),
            dropped: Default::default(),
            rejected: Default::default(),
        });
        let weak = Arc::downgrade(&service);
        std::thread::Builder::new()
            .name("topology-gossip".into())
            .spawn(move || Worker::run(weak, rx, signer))?;
        Ok(service)
    }

    fn epoch_ms(&self) -> u64 {
        u64::from(self.cfg.epoch_duration_secs) * 1000
    }

    pub(crate) fn set_schedule(&self, schedule: &ProducerAuthoritySchedule) {
        if self.schedule.read().unwrap().as_deref() != Some(schedule) {
            let mut active = self.schedule.write().unwrap();
            *self.samples.lock().unwrap() = Measurements::default();
            *active = Some(Arc::new(schedule.clone()));
        }
    }

    fn active(&self, name: Name) -> bool {
        self.schedule.read().unwrap().as_ref().is_some_and(|s| {
            s.producers.len() <= wire::MAX_TOPOLOGY_EDGES
                && s.producers.iter().any(|p| p.producer_name == name)
        })
    }

    pub(crate) fn snapshot(&self) -> Value {
        let published = self.published.read().unwrap().clone();
        let mut result = published.as_ref().clone();
        result["reports_valid"] = self.accepted.load(Ordering::Relaxed).into();
        result["reports_rejected"] = self.rejected.load(Ordering::Relaxed).into();
        result["queue_drops"] = self.dropped.load(Ordering::Relaxed).into();
        result
    }

    pub(crate) fn write_metrics(&self, body: &mut String) {
        use std::fmt::Write;
        let view = self.published.read().unwrap().clone();
        for (metric, value) in [
            ("epoch_id", view["epoch"].as_u64()),
            (
                "reporters_active",
                view["graph"]["covered_producers"].as_u64(),
            ),
            ("coverage_bps", view["graph"]["coverage_bps"].as_u64()),
        ] {
            if let Some(value) = value {
                let _ = writeln!(
                    body,
                    "# TYPE antelope_topology_{metric} gauge\nantelope_topology_{metric} {value}"
                );
            }
        }
        let _ = writeln!(
            body,
            "# TYPE antelope_topology_reports_valid_total counter\nantelope_topology_reports_valid_total {}",
            self.accepted.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            body,
            "# TYPE antelope_topology_reports_rejected_total counter\nantelope_topology_reports_rejected_total {}",
            self.rejected.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            body,
            "# TYPE antelope_topology_reports_dropped_total counter\nantelope_topology_reports_dropped_total {}",
            self.dropped.load(Ordering::Relaxed)
        );
    }

    pub(crate) fn record_apply(&self, us: u64, billed_cpu_us: Option<u64>) {
        let mut s = self.samples.lock().unwrap();
        s.advance(unix_ms() / self.epoch_ms());
        let applied = us.min(u64::from(u32::MAX - 1)) as u32;
        s.max_apply_us = Some(s.max_apply_us.unwrap_or_default().max(applied));
        push_bounded(&mut s.apply, applied, 4095);
        if let Some(billed) = billed_cpu_us {
            let ratio =
                (us.saturating_mul(100) / billed.max(1_000)).min(u64::from(u16::MAX - 1)) as u16;
            s.peak_cpu_skew = Some(s.peak_cpu_skew.unwrap_or_default().max(ratio));
        }
    }
}

impl TopologyTransport for TopologyService {
    fn subscribe(&self) -> broadcast::Receiver<Relay> {
        self.relay.subscribe()
    }
    fn try_receive(&self, ingress: u64, report: WireSignedTopologyReport) {
        if self.ingress.try_send((ingress, report)).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn peer_label(&self, configured_endpoint: &str) -> Option<Name> {
        self.cfg.peer_labels.get(configured_endpoint).copied()
    }
    fn keepalive(&self, producer: Name, rtt_us: u64) {
        if !self.active(producer) {
            return;
        }
        let mut samples = self.samples.lock().unwrap();
        samples.advance(unix_ms() / self.epoch_ms());
        let s = samples.edges.entry(producer).or_default();
        if let Some(prev) = s.last_rtt_us {
            let delta = rtt_us.abs_diff(prev);
            s.jitter_us = (u128::from(s.jitter_us) * 15 + u128::from(delta)).div_euclid(16) as u64;
        }
        s.last_rtt_us = Some(rtt_us);
        push(&mut s.rtt, milliseconds(rtt_us));
        push(&mut s.outcomes, true);
    }
    fn keepalive_missed(&self, producer: Name) {
        if !self.active(producer) {
            return;
        }
        let mut samples = self.samples.lock().unwrap();
        samples.advance(unix_ms() / self.epoch_ms());
        push(
            &mut samples.edges.entry(producer).or_default().outcomes,
            false,
        );
    }
    fn block_arrived(&self, id: Checksum256, producer: Name, block_time_us: i64, received_us: i64) {
        let lag = received_us.saturating_sub(block_time_us);
        // Historical sync and future-dated blocks cannot measure live propagation.
        if !(0..=65_534_000).contains(&lag) || !self.active(producer) {
            return;
        }
        let mut s = self.samples.lock().unwrap();
        s.advance(unix_ms() / self.epoch_ms());
        if !s.recent.contains(&id) {
            push(&mut s.recent, id);
            push(
                &mut s.edges.entry(producer).or_default().lag,
                milliseconds(lag as u64),
            );
        }
    }
}

struct Stored {
    seq: u64,
    // Equal signed sequence numbers with different bodies are discarded for this epoch.
    body: Option<TopologyReportBody>,
}

#[derive(Default)]
struct Worker {
    schedule: Option<Arc<ProducerAuthoritySchedule>>,
    reports: BTreeMap<(u64, Name), Stored>,
    last_sent: Option<u64>,
    advisor: ScheduleAdvisor,
    closed_view: Option<(u64, Value)>,
}

impl Worker {
    fn run(
        service: Weak<TopologyService>,
        rx: mpsc::Receiver<Received>,
        signer: Option<Arc<dyn BlockSigner>>,
    ) {
        let mut worker = Self::default();
        let mut next_tick = Instant::now();
        loop {
            let input = match rx.recv_timeout(Duration::from_secs(1)) {
                Ok(input) => Some(input),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let Some(svc) = service.upgrade() else { break };
            let Some(schedule) = svc.schedule.read().unwrap().clone() else {
                continue;
            };
            let now = unix_ms();
            if worker
                .schedule
                .as_ref()
                .is_none_or(|s| !Arc::ptr_eq(s, &schedule))
            {
                if worker.schedule.is_some() {
                    let closed = (now / svc.epoch_ms()).saturating_sub(2);
                    worker
                        .advisor
                        .invalidate_schedule(closed, svc.cfg.epoch_duration_secs);
                } else {
                    worker.advisor = ScheduleAdvisor::new(svc.cfg.schedule_optimizer.clone());
                }
                worker.schedule = Some(schedule.clone());
                worker.last_sent = None;
                worker.closed_view = None;
                worker.reports.clear();
                next_tick = Instant::now();
            }
            if let Some((ingress, report)) = input {
                worker.admit(&svc, &schedule, now, Some(ingress), report);
            }
            if Instant::now() >= next_tick {
                worker.tick(&svc, &schedule, signer.as_deref(), now);
                next_tick = Instant::now() + Duration::from_secs(5);
            }
        }
    }

    fn admit(
        &mut self,
        svc: &TopologyService,
        schedule: &ProducerAuthoritySchedule,
        now: u64,
        ingress: Option<u64>,
        mut report: WireSignedTopologyReport,
    ) {
        let key = (report.body.epoch_id, report.body.reporter);
        if let Some(old) = self.reports.get(&key)
            && (old.seq > report.body.seq
                || (old.seq == report.body.seq
                    && (old.body.is_none() || old.body.as_ref() == Some(&report.body))))
        {
            return;
        }
        if schedule.producers.len() > wire::MAX_TOPOLOGY_EDGES
            || report
                .verify(&svc.chain, schedule, now, svc.epoch_ms())
                .is_err()
        {
            svc.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
        svc.accepted.fetch_add(1, Ordering::Relaxed);
        if let Some(old) = self.reports.get_mut(&key)
            && old.seq == report.body.seq
        {
            // Forward the second authenticated body once so other observers that saw
            // the first can also exclude this producer's conflicting measurement.
            old.body = None;
        } else {
            self.reports.insert(
                key,
                Stored {
                    seq: report.body.seq,
                    body: Some(report.body.clone()),
                },
            );
        }
        if ingress.is_some() {
            if report.ttl <= 1 {
                return;
            }
            report.ttl -= 1;
        }
        let _ = svc.relay.send((ingress, Arc::new(report)));
    }

    fn tick(
        &mut self,
        svc: &TopologyService,
        schedule: &ProducerAuthoritySchedule,
        signer: Option<&dyn BlockSigner>,
        now: u64,
    ) {
        let epoch = now / svc.epoch_ms();
        self.reports
            .retain(|(e, _), _| e.saturating_add(HISTORY_EPOCHS + 1) >= epoch);
        if schedule.producers.len() > wire::MAX_TOPOLOGY_EDGES {
            *svc.published.write().unwrap() = Arc::new(
                json!({"enabled":true,"status":"schedule_too_large","schedule_version":schedule.version}),
            );
            return;
        }
        if self.last_sent != Some(epoch)
            && now % svc.epoch_ms() >= svc.epoch_ms() * 3 / 4
            && let Some(signer) = signer
            && let Some(reporter) = svc.cfg.reporter
            && let Some(authority) = schedule
                .producers
                .iter()
                .find(|p| p.producer_name == reporter)
                .map(|p| &p.authority)
            && signer.can_satisfy(authority)
        {
            let (active_peers, head_lag_blocks) = svc
                .telemetry
                .upgrade()
                .map_or((u16::MAX, u16::MAX), |hub| hub.topology_peer_counts());
            let mut samples = svc.samples.lock().unwrap();
            samples.advance(epoch);
            let body = TopologyReportBody {
                version: 1,
                chain_id_prefix: svc.chain.0[..8].try_into().unwrap(),
                reporter,
                epoch_id: epoch,
                seq: now,
                timestamp_ms: now,
                schedule_version: schedule.version,
                self_metrics: NodeSelfMetrics {
                    active_peers,
                    head_lag_blocks,
                    peak_cpu_skew_x100: samples.peak_cpu_skew.unwrap_or(u16::MAX),
                    apply_p50_us: quantile(&samples.apply, 50).unwrap_or(u32::MAX),
                    apply_p99_us: quantile(&samples.apply, 99).unwrap_or(u32::MAX),
                    apply_max_us: samples.max_apply_us.unwrap_or(u32::MAX),
                    ..Default::default()
                },
                edges: samples.edges(reporter),
            };
            drop(samples);
            if let Ok(digest) = body.signing_digest(&svc.chain)
                && let Ok(signatures) = signer.sign_block_id(&digest, authority)
            {
                self.admit(
                    svc,
                    schedule,
                    now,
                    None,
                    WireSignedTopologyReport {
                        ttl: svc.cfg.gossip_ttl,
                        body,
                        auth: TopologySignerAuth::ProducerBlockKey { signatures },
                    },
                );
                self.last_sent = Some(epoch);
            }
        }
        // The wire accepts reports from the neighboring epochs. An epoch is
        // closed only once its one-epoch grace period has also elapsed.
        let closed = epoch.saturating_sub(2);
        if self.closed_view.as_ref().is_none_or(|(e, _)| *e != closed) {
            let names: Vec<_> = schedule.producers.iter().map(|p| p.producer_name).collect();
            let bodies = self.reports.values().filter_map(|s| s.body.as_ref());
            let view = TopologyMap::build(svc.chain, closed, schedule.version, &names, bodies)
                .and_then(|map| {
                    let recommendation = self.advisor.recommend(&map, &names, svc.block_ms, svc.cfg.epoch_duration_secs)?;
                    Ok(json!({"enabled":true,"epoch":closed,"schedule_version":schedule.version,"graph":map,"schedule_advisor":recommendation}))
                })
                .unwrap_or_else(|e| json!({"enabled":true,"status":"unavailable","reason":e.to_string()}));
            self.closed_view = Some((closed, view));
        }
        let mut latest = BTreeMap::new();
        for body in self.reports.values().filter_map(|s| s.body.as_ref()) {
            latest.insert(body.reporter, body);
        }
        let mut view = self.closed_view.as_ref().unwrap().1.clone();
        view["reports"] = self
            .reports
            .values()
            .filter(|s| s.body.is_some())
            .count()
            .into();
        view["latest_reports"] = json!(latest.values().collect::<Vec<_>>());
        *svc.published.write().unwrap() = Arc::new(view);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::PrivateKey;
    use antelope_primitives::{
        BlockSigningAuthority, BlockSigningAuthorityV0, KeyWeight, ProducerAuthority,
    };

    const CHAIN: Checksum256 = Checksum256([0x31; 32]);
    const EPOCH_MS: u64 = 120_000;

    fn service() -> TopologyService {
        TopologyService {
            cfg: TopologyConfig::default(),
            chain: CHAIN,
            telemetry: Weak::new(),
            block_ms: 200,
            schedule: Default::default(),
            samples: Default::default(),
            ingress: mpsc::sync_channel(1).0,
            relay: broadcast::channel(8).0,
            published: RwLock::new(Arc::new(json!({}))),
            accepted: Default::default(),
            dropped: Default::default(),
            rejected: Default::default(),
        }
    }

    fn authority(key: &PrivateKey) -> ProducerAuthoritySchedule {
        ProducerAuthoritySchedule {
            version: 9,
            producers: vec![ProducerAuthority {
                producer_name: Name(1),
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key.public_key(),
                        weight: 1,
                    }],
                }),
            }],
        }
    }

    fn signed(key: &PrivateKey, epoch: u64, seq: u64, peers: u16) -> WireSignedTopologyReport {
        let body = TopologyReportBody {
            version: 1,
            chain_id_prefix: [0x31; 8],
            reporter: Name(1),
            epoch_id: epoch,
            seq,
            timestamp_ms: epoch * EPOCH_MS,
            schedule_version: 9,
            self_metrics: NodeSelfMetrics {
                active_peers: peers,
                ..Default::default()
            },
            edges: vec![],
        };
        let sig = key
            .sign_digest(&body.signing_digest(&CHAIN).unwrap())
            .unwrap();
        WireSignedTopologyReport {
            ttl: 4,
            body,
            auth: TopologySignerAuth::ProducerBlockKey {
                signatures: vec![sig],
            },
        }
    }

    #[test]
    fn admission_verifies_before_replacement_and_relays_conflicts_once() {
        let svc = service();
        let mut rx = svc.subscribe();
        let key = PrivateKey::from_k1_bytes([0x11; 32]).unwrap();
        let rotated = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let schedule = authority(&key);
        let mut worker = Worker::default();
        let now = 8 * EPOCH_MS;
        let original = signed(&key, 8, 3, 10);
        worker.admit(&svc, &schedule, now, Some(17), original.clone());
        let (source, forwarded) = rx.try_recv().unwrap();
        assert_eq!(source, Some(17));
        assert_eq!(forwarded.ttl, 3);
        assert_eq!(forwarded.body, original.body);
        worker.admit(&svc, &schedule, now, Some(18), original.clone());
        worker.admit(&svc, &schedule, now, Some(18), signed(&rotated, 8, 3, 11));
        assert!(rx.try_recv().is_err());
        assert_eq!(
            worker.reports[&(8, Name(1))].body.as_ref(),
            Some(&original.body)
        );
        let conflicting = signed(&key, 8, 3, 11);
        worker.admit(&svc, &schedule, now, Some(18), conflicting.clone());
        assert_eq!(rx.try_recv().unwrap().0, Some(18));
        worker.admit(&svc, &schedule, now, Some(19), conflicting);
        assert!(rx.try_recv().is_err());
        assert!(worker.reports[&(8, Name(1))].body.is_none());
        let mut correction = signed(&key, 8, 4, 12);
        correction.ttl = 1;
        worker.admit(&svc, &schedule, now, Some(17), correction.clone());
        assert!(rx.try_recv().is_err());
        assert_eq!(
            worker.reports[&(8, Name(1))].body.as_ref(),
            Some(&correction.body)
        );
        worker.admit(
            &svc,
            &authority(&rotated),
            now,
            None,
            signed(&key, 8, 5, 13),
        );
        worker.admit(&svc, &schedule, now, Some(17), signed(&key, 4, 4, 1));
        assert_eq!(svc.rejected.load(Ordering::Relaxed), 3);
        assert_eq!(worker.reports.len(), 1);
    }

    #[test]
    fn closed_graph_waits_for_entire_grace_epoch_and_latest_reports_update_sooner() {
        let svc = service();
        let key = PrivateKey::from_k1_bytes([0x22; 32]).unwrap();
        let schedule = authority(&key);
        let mut worker = Worker::default();
        worker.tick(&svc, &schedule, None, 10 * EPOCH_MS);
        let before = svc.snapshot();
        assert_eq!(before["epoch"], 8);
        // Report nine arrives during its grace epoch. It is visible immediately
        // after publication and will enter the next immutable graph.
        worker.admit(&svc, &schedule, 10 * EPOCH_MS, None, signed(&key, 9, 1, 8));
        worker.tick(&svc, &schedule, None, 10 * EPOCH_MS);
        let current = svc.snapshot();
        assert_eq!(current["graph"], before["graph"]);
        assert_eq!(current["latest_reports"][0]["epoch_id"], 9);
        worker.tick(&svc, &schedule, None, 11 * EPOCH_MS);
        let closed = svc.snapshot();
        assert_eq!(closed["epoch"], 9);
        assert_eq!(closed["graph"]["nodes"][0]["last_report_epoch"], 9);
    }

    #[test]
    fn metrics_distinguish_lost_keepalives_and_skip_historical_and_duplicate_blocks() {
        let mut svc = service();
        let endpoint = "peer.internal.example:9899";
        svc.cfg.peer_labels.insert(endpoint.into(), Name(1));
        let key = PrivateKey::from_k1_bytes([0x33; 32]).unwrap();
        svc.set_schedule(&authority(&key));
        assert_eq!(svc.peer_label(endpoint), Some(Name(1)));
        assert_eq!(svc.peer_label("other.example:9899"), None);
        svc.keepalive(Name(1), 9_000);
        svc.keepalive(Name(1), 13_000);
        svc.keepalive_missed(Name(1));
        svc.block_arrived(CHAIN, Name(1), 5_000_000, 5_025_000);
        svc.block_arrived(CHAIN, Name(1), 5_000_000, 5_926_000);
        svc.block_arrived(Checksum256([2; 32]), Name(1), 5_000_000, 90_000_000);
        svc.record_apply(200_000, Some(1340));
        svc.record_apply(50, None);
        let s = svc.samples.lock().unwrap();
        let edges = s.edges(Name(2));
        assert_eq!(edges.len(), 1);
        let e = &edges[0];
        assert_eq!((e.rtt_p50_ms, e.rtt_p95_ms, e.loss_bps), (9, 13, 3333));
        assert_eq!((e.block_prop_p50_ms, e.block_prop_p95_ms), (25, 25));
        assert_eq!(s.peak_cpu_skew, Some(14925));
        assert_eq!(quantile(&s.apply, 99), Some(200_000));
        assert!(!serde_json::to_string(&edges).unwrap().contains(endpoint));
    }

    #[test]
    fn same_version_authority_rotation_starts_a_new_measurement_window() {
        let svc = service();
        let first = authority(&PrivateKey::from_k1_bytes([0x11; 32]).unwrap());
        let rotated = authority(&PrivateKey::from_k1_bytes([0x22; 32]).unwrap());
        svc.set_schedule(&first);
        let before = svc.schedule.read().unwrap().clone().unwrap();
        svc.keepalive(Name(1), 15_000);
        svc.set_schedule(&first);
        assert!(Arc::ptr_eq(
            &before,
            svc.schedule.read().unwrap().as_ref().unwrap()
        ));
        assert!(!svc.samples.lock().unwrap().edges.is_empty());
        svc.set_schedule(&rotated);
        assert!(!Arc::ptr_eq(
            &before,
            svc.schedule.read().unwrap().as_ref().unwrap()
        ));
        assert!(svc.samples.lock().unwrap().edges.is_empty());
    }

    #[test]
    fn config_defaults_to_disabled_observer_and_validates_explicit_signing_and_advice() {
        let mut cfg = TopologyConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.sign_with, ReportSigner::None);
        cfg.validate().unwrap();
        cfg.sign_with = ReportSigner::ProducerBlockKey;
        assert!(cfg.validate().is_err());
        cfg.reporter = Some(Name(1));
        cfg.validate().unwrap();
        cfg.schedule_optimizer.hysteresis_epochs = 0;
        assert!(cfg.validate().is_err());
    }
}

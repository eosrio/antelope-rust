//! Opt-in transport for signed topology telemetry on existing full-node sessions.
use std::sync::Arc;
use std::time::{Duration, Instant};

use antelope_primitives::{Checksum256, Name};
use tokio::sync::{broadcast, watch};

use crate::p2p::{HandshakeMessage, NetMessage};
use crate::topology::wire::{MAX_TOPOLOGY_REPORT_BYTES, WireSignedTopologyReport};

pub(crate) type TopologyBroadcast = (Option<u64>, Arc<WireSignedTopologyReport>);

/// All methods called on the socket tasks must be nonblocking. The service's broadcast
/// channel has 64 slots and drops lagged reports independently of the consensus queues.
pub(crate) trait TopologyTransport: Send + Sync {
    fn subscribe(&self) -> broadcast::Receiver<TopologyBroadcast>;
    fn try_receive(&self, ingress: u64, report: WireSignedTopologyReport);
    fn peer_label(&self, configured_endpoint: &str) -> Option<Name>;
    fn keepalive(&self, producer: Name, rtt_us: u64);
    fn keepalive_missed(&self, producer: Name);
    fn block_arrived(
        &self,
        block_id: Checksum256,
        producer: Name,
        block_time_us: i64,
        received_us: i64,
    );
}

pub(crate) fn normal_session(address: &str) -> bool {
    !address.contains(":blk") && !address.contains(":trx")
}

pub(crate) fn supports_topology(hs: &HandshakeMessage) -> bool {
    if !normal_session(&hs.p2p_address) {
        return false;
    }
    hs.agent.split_whitespace().any(|group| {
        group
            .strip_prefix("(+")
            .and_then(|s| s.strip_suffix(')'))
            .is_some_and(|tokens| {
                tokens
                    .split(',')
                    .any(|token| matches!(token, "topo1" | "+topo1"))
            })
    })
}

pub(crate) struct TopologySession {
    service: Option<Arc<dyn TopologyTransport>>,
    scope: watch::Sender<Option<u64>>,
    // 24 initial reports, replenishing one every two seconds.
    tokens: u32,
    refill: Instant,
}

pub(crate) struct TopologyOutput {
    service: Option<Arc<dyn TopologyTransport>>,
    scope: watch::Receiver<Option<u64>>,
    reports: Option<broadcast::Receiver<TopologyBroadcast>>,
}

impl TopologySession {
    pub(crate) fn new(service: Option<Arc<dyn TopologyTransport>>) -> (Self, TopologyOutput) {
        let (scope, updates) = watch::channel(None);
        let output = TopologyOutput {
            service: service.clone(),
            scope: updates,
            reports: None,
        };
        (
            Self {
                service,
                scope,
                tokens: 24,
                refill: Instant::now(),
            },
            output,
        )
    }

    pub(crate) fn negotiate(&self, peer_id: u64, hs: &HandshakeMessage) {
        let scope = (self.service.is_some() && supports_topology(hs)).then_some(peer_id);
        self.scope.send_if_modified(|current| {
            if *current == scope {
                false
            } else {
                *current = scope;
                true
            }
        });
    }

    /// Returns false for an unnegotiated, oversized or malformed frame. Over-budget reports
    /// are dropped before decoding and never compete with consensus verification.
    pub(crate) fn receive(&mut self, payload: &[u8]) -> bool {
        let (Some(service), Some(ingress)) = (self.service.as_ref(), *self.scope.borrow()) else {
            return false;
        };
        if payload.len() > MAX_TOPOLOGY_REPORT_BYTES || payload.first() != Some(&15) {
            return false;
        }
        let replenished = self.refill.elapsed().as_secs() / 2;
        if replenished != 0 {
            self.tokens = self
                .tokens
                .saturating_add(replenished.min(24) as u32)
                .min(24);
            self.refill += Duration::from_secs(replenished * 2);
        }
        if self.tokens == 0 {
            return true;
        }
        self.tokens -= 1;
        match NetMessage::decode_negotiated_topology(payload) {
            Ok(NetMessage::TopologyReport(report)) => {
                service.try_receive(ingress, *report);
                true
            }
            _ => false,
        }
    }
}

impl TopologyOutput {
    pub(crate) async fn next_frame(&mut self) -> Vec<u8> {
        let Some(service) = &self.service else {
            return std::future::pending().await;
        };
        loop {
            if self.scope.has_changed().unwrap_or(false) {
                self.reports = self.scope.borrow_and_update().map(|_| service.subscribe());
            }
            if let Some(reports) = &mut self.reports {
                tokio::select! {
                    biased;
                    changed = self.scope.changed() => {
                        if changed.is_err() { return std::future::pending().await }
                        self.reports = self.scope.borrow_and_update().map(|_| service.subscribe());
                    }
                    received = reports.recv() => match received {
                        Ok((ingress, report)) => {
                            let peer = *self.scope.borrow();
                            if peer.is_some() && ingress != peer &&
                                let Ok(frame) = NetMessage::encode_topology_frame(&report) { return frame }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => return std::future::pending().await,
                    }
                }
            } else {
                if self.scope.changed().await.is_err() {
                    return std::future::pending().await;
                }
                self.reports = self.scope.borrow_and_update().map(|_| service.subscribe());
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct PendingKeepalive(std::sync::Mutex<Option<(i64, Instant)>>);

impl PendingKeepalive {
    pub(crate) fn begin(&self, org: i64) -> bool {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace((org, Instant::now()))
            .is_some()
    }

    /// Only a response matching this session's outstanding ping can contribute a sample.
    pub(crate) fn finish(&self, reply: &crate::p2p::TimeMessage) -> Option<(u64, u64)> {
        let mut pending = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (org, sent) = (*pending)?;
        if reply.org != org || reply.xmt == 0 {
            return None;
        }
        *pending = None;
        let elapsed = u64::try_from(sent.elapsed().as_micros()).unwrap_or(u64::MAX);
        let processing = u64::try_from(reply.xmt.saturating_sub(reply.rec)).unwrap_or(0) / 1000;
        Some((elapsed, elapsed.saturating_sub(processing)))
    }
}

pub(crate) struct TopologyArrivals {
    timing: antelope_primitives::TimingSpec,
    service: Arc<dyn TopologyTransport>,
    pending: std::sync::Mutex<std::collections::VecDeque<(Checksum256, i64)>>,
}

impl TopologyArrivals {
    pub(crate) fn new(
        timing: antelope_primitives::TimingSpec,
        service: Arc<dyn TopologyTransport>,
    ) -> Self {
        Self {
            timing,
            service,
            pending: std::sync::Mutex::default(),
        }
    }
    fn live_time(&self, slot: antelope_primitives::BlockSlot, now: i64) -> Option<i64> {
        let time = self.timing.slot_to_timestamp_us(slot).ok()?;
        // Historical sync and far-future timestamps are outside the representable latency window.
        (now.abs_diff(time) <= 65_534_000).then_some(time)
    }
    pub(crate) fn observe(
        &self,
        slot: antelope_primitives::BlockSlot,
        bytes: &[u8],
        received: i64,
    ) {
        if self.live_time(slot, received).is_none() {
            return;
        }
        let digest = antelope_crypto::sha256(bytes);
        let mut q = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, first)) = q.iter_mut().find(|(d, _)| *d == digest) {
            *first = (*first).min(received);
            return;
        }
        if q.len() == 512 {
            q.pop_front();
        }
        q.push_back((digest, received));
    }
    pub(crate) fn accepted(
        &self,
        id: Checksum256,
        producer: Name,
        slot: antelope_primitives::BlockSlot,
        bytes: &[u8],
        now: i64,
    ) {
        let Some(time) = self.live_time(slot, now) else {
            return;
        };
        let digest = antelope_crypto::sha256(bytes);
        let mut q = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(i) = q.iter().position(|(d, _)| *d == digest) else {
            return;
        };
        if let Some((_, received)) = q.remove(i) {
            drop(q);
            self.service.block_arrived(id, producer, time, received);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::{DEFAULT_MAX_FRAME_BYTES, P2pClient, TimeMessage};
    use crate::p2p_server::{InMemoryBlockProvider, P2pServer, P2pServerConfig, PeerRegistry};
    use crate::topology::wire::{TopologyReportBody, TopologySignerAuth};
    use antelope_primitives::{BlockSlot, TimingSpec, WireSignature};
    use std::sync::Mutex;

    struct Service {
        tx: broadcast::Sender<TopologyBroadcast>,
        received: Mutex<Vec<u64>>,
        arrivals: Mutex<Vec<(Name, i64)>>,
    }

    impl Default for Service {
        fn default() -> Self {
            Self {
                tx: broadcast::channel(64).0,
                received: Mutex::default(),
                arrivals: Mutex::default(),
            }
        }
    }

    impl TopologyTransport for Service {
        fn subscribe(&self) -> broadcast::Receiver<TopologyBroadcast> {
            self.tx.subscribe()
        }
        fn try_receive(&self, ingress: u64, _: WireSignedTopologyReport) {
            self.received.lock().unwrap().push(ingress);
        }
        fn peer_label(&self, _: &str) -> Option<Name> {
            None
        }
        fn keepalive(&self, _: Name, _: u64) {}
        fn keepalive_missed(&self, _: Name) {}
        fn block_arrived(&self, _: Checksum256, producer: Name, _: i64, received: i64) {
            self.arrivals.lock().unwrap().push((producer, received));
        }
    }

    fn report() -> WireSignedTopologyReport {
        WireSignedTopologyReport {
            ttl: 2,
            body: TopologyReportBody {
                version: 1,
                chain_id_prefix: [1; 8],
                reporter: Name(1),
                epoch_id: 1,
                seq: 1,
                timestamp_ms: 60_000,
                schedule_version: 0,
                self_metrics: Default::default(),
                edges: vec![],
            },
            auth: TopologySignerAuth::ProducerBlockKey {
                signatures: vec![WireSignature::K1([1; 65])],
            },
        }
    }

    fn handshake(agent: &str) -> HandshakeMessage {
        let id = Checksum256([1; 32]);
        let mut hs = HandshakeMessage::new_full_node(id, id, 0, id, 0, id, 1);
        hs.agent = agent.to_owned();
        hs
    }

    #[test]
    fn exact_capabilities_and_session_gate() {
        let service = Arc::new(Service::default());
        let (mut session, _) = TopologySession::new(Some(service.clone()));
        let payload = NetMessage::encode_topology_frame(&report()).unwrap();
        let body = &payload[4..];
        assert!(NetMessage::decode_payload(body).is_err());
        assert!(!session.receive(body));
        for agent in ["spring", "+topo1", "node (+topo10)", "node (+foo,++topo1)"] {
            assert!(!supports_topology(&handshake(agent)));
        }
        let mut hs = handshake("antelope-rust-node (+foo,topo1)");
        assert!(supports_topology(&hs));
        session.negotiate(7, &hs);
        assert!(session.receive(body));
        assert_eq!(*service.received.lock().unwrap(), [7]);
        session.tokens = 0;
        assert!(session.receive(body));
        assert_eq!(*service.received.lock().unwrap(), [7]);
        session.refill -= Duration::from_secs(2);
        assert!(session.receive(body));
        assert_eq!(*service.received.lock().unwrap(), [7, 7]);
        hs.p2p_address.push_str(":blk");
        session.negotiate(7, &hs);
        assert!(!session.receive(body));
    }

    #[tokio::test]
    async fn negotiated_normal_socket_exchanges_reports_and_excludes_ingress() {
        let timeout = Duration::from_secs(2);
        let chain = Checksum256([1; 32]);
        let service = Arc::new(Service::default());
        let registry = Arc::new(PeerRegistry::new());
        registry.set_topology_transport(service.clone()).unwrap();
        let config = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain);
        let (handle, _events) = P2pServer::bind_with_registry(
            config,
            Arc::new(InMemoryBlockProvider::new(chain)),
            registry,
        )
        .await
        .unwrap();
        let mut client = P2pClient::connect_full_node_with_node_id(
            &handle.local_addr().to_string(),
            Checksum256([2; 32]),
            timeout,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        client.enable_topology();
        let hs = client
            .handshake(chain, 0, Checksum256::ZERO, 0, Checksum256::ZERO, timeout)
            .await
            .unwrap();
        assert!(supports_topology(&hs));
        let (mut read, mut write) = client.into_split();
        let report = Arc::new(report());
        let frame = NetMessage::encode_topology_frame(&report).unwrap();
        write.send_raw_frame(&frame, timeout).await.unwrap();
        let ingress = tokio::time::timeout(timeout, async {
            loop {
                if service.tx.receiver_count() == 1
                    && let Some(id) = service.received.lock().unwrap().first()
                {
                    break *id;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // A local report is delivered. The preceding report from this same ingress is skipped.
        let mut skipped = (*report).clone();
        skipped.body.seq += 1;
        service.tx.send((Some(ingress), Arc::new(skipped))).unwrap();
        service.tx.send((None, report)).unwrap();
        tokio::time::timeout(timeout, async {
            loop {
                let body = read.recv_frame_payload(timeout).await.unwrap();
                if body.first() == Some(&15) {
                    assert_eq!(body, frame[4..]);
                    break;
                }
            }
        })
        .await
        .unwrap();
        handle.wait_stopped().await;
    }

    #[tokio::test]
    async fn ordinary_and_light_peers_stay_on_the_spring_wire() {
        let timeout = Duration::from_secs(2);
        let chain = Checksum256([1; 32]);
        let service = Arc::new(Service::default());
        let registry = Arc::new(PeerRegistry::new());
        registry.set_topology_transport(service.clone()).unwrap();
        let config = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), chain);
        let (handle, _events) = P2pServer::bind_with_registry(
            config,
            Arc::new(InMemoryBlockProvider::new(chain)),
            registry,
        )
        .await
        .unwrap();
        let address = handle.local_addr().to_string();
        let mut spring = P2pClient::connect_full_node_with_node_id(
            &address,
            Checksum256([2; 32]),
            timeout,
            DEFAULT_MAX_FRAME_BYTES,
        )
        .await
        .unwrap();
        let mut light = P2pClient::connect(&address, chain, timeout, DEFAULT_MAX_FRAME_BYTES)
            .await
            .unwrap();
        light.enable_topology(); // even an explicitly opted-in light client must not advertise it.
        for client in [&mut spring, &mut light] {
            client
                .handshake(chain, 0, Checksum256::ZERO, 0, Checksum256::ZERO, timeout)
                .await
                .unwrap();
            // Barrier: this peer has finished its handshake and remains connected for normal work.
            client
                .send_message(
                    &NetMessage::Time(TimeMessage {
                        org: 0,
                        rec: 0,
                        xmt: 42,
                        dst: 0,
                    }),
                    timeout,
                )
                .await
                .unwrap();
            loop {
                if matches!(client.recv_message(timeout).await.unwrap(), NetMessage::Time(t) if t.org == 42)
                {
                    break;
                }
            }
        }
        assert_eq!(service.tx.receiver_count(), 0);
        assert!(service.tx.send((None, Arc::new(report()))).is_err());
        handle.wait_stopped().await;
    }

    #[test]
    fn receipt_is_from_an_accepted_live_block_and_matching_ping() {
        let service = Arc::new(Service::default());
        let timing = TimingSpec::ANTELOPE_500MS;
        let arrivals = TopologyArrivals::new(timing, service.clone());
        let slot = BlockSlot::new(100);
        let time = timing.slot_to_timestamp_us(slot).unwrap();
        let producer = Name(1);
        let id = Checksum256([1; 32]);
        arrivals.observe(slot, b"sibling", time + 5);
        arrivals.accepted(id, producer, slot, b"accepted", time + 10);
        arrivals.observe(slot, b"accepted", time + 15);
        arrivals.observe(slot, b"accepted", time + 25);
        arrivals.accepted(id, producer, slot, b"accepted", time + 30);
        arrivals.accepted(id, producer, slot, b"accepted", time + 40);
        arrivals.observe(slot, b"historical", time + 100_000_000);
        arrivals.accepted(id, producer, slot, b"historical", time + 100_000_001);
        assert_eq!(*service.arrivals.lock().unwrap(), [(producer, time + 15)]);
        let ping = PendingKeepalive::default();
        assert!(!ping.begin(10));
        assert!(ping.begin(20));
        let pong = |org| TimeMessage {
            org,
            rec: 1,
            xmt: 1,
            dst: 0,
        };
        assert!(ping.finish(&pong(10)).is_none());
        assert!(ping.finish(&pong(20)).is_some());
        assert!(ping.finish(&pong(20)).is_none());
    }
}

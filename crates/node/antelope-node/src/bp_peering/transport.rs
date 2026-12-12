//! Mutually authenticated BP extension on an existing Antelope TCP session.
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use antelope_primitives::{Checksum256, FcDecode, FcEncode, Name};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use super::auth::{AuthChallenge, AuthProof, AuthRole, AuthTranscript};
use super::envelope::{SignedBpPeeringKey, WireEncryptedBpEnvelope};
use crate::p2p::HandshakeMessage;

/// Maximum complete BP network payload including its two variant tags.
pub const MAX_BP_FRAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Off,
    Prefer,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivatePacket {
    Key(SignedBpPeeringKey),
    Envelope(WireEncryptedBpEnvelope),
}

/// Verified senders are bounded per session. Service implementations must use try_send and
/// never perform disk or network I/O inside the receive/authority callbacks.
pub(crate) trait BpTransport: Send + Sync {
    fn outbound_policy(&self, configured_endpoint: &str) -> (Mode, Option<Name>);
    fn timeout(&self) -> Duration;
    fn blocks_only(&self) -> bool;
    fn prove(
        &self,
        transcript: &AuthTranscript,
        now_ms: u64,
        allow_stale: bool,
    ) -> Result<AuthProof>;
    fn verify(
        &self,
        transcript: &AuthTranscript,
        proof: &AuthProof,
        now_ms: u64,
        allow_stale: bool,
    ) -> Result<()>;
    fn verified(
        &self,
        id: u64,
        proof: &AuthProof,
        out: mpsc::Sender<Arc<PrivatePacket>>,
        outbound_endpoint: Option<&str>,
        allow_stale: bool,
    ) -> Result<watch::Receiver<bool>>;
    fn current(&self, id: u64) -> bool;
    fn private_current(&self, id: u64) -> bool;
    /// Permits retention of the existing socket only, during the canonical fork switch.
    fn temporarily_suspended(&self, _id: u64) -> bool {
        false
    }
    fn permit_packet(&self, id: u64, _packet: &PrivatePacket) -> bool {
        self.private_current(id)
    }
    fn received(&self, id: u64, packet: PrivatePacket);
    fn set_healthy(&self, id: u64, healthy: bool);
    fn disconnected(&self, id: u64);
}

fn retained_session(service: &dyn BpTransport, id: u64) -> bool {
    // The writer can finish the fork between the current-authority and hold reads.
    service.current(id) || service.temporarily_suspended(id) || service.current(id)
}
pub(crate) fn supports(hs: &HandshakeMessage) -> bool {
    !hs.p2p_address.contains(":blk")
        && !hs.p2p_address.contains(":trx")
        && hs.agent.split_ascii_whitespace().any(|group| {
            group
                .strip_prefix("(+")
                .and_then(|s| s.strip_suffix(')'))
                .is_some_and(|tokens| {
                    tokens
                        .split(',')
                        .any(|s| matches!(s, "bpauth2" | "+bpauth2"))
                })
        })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn payload(tag: u8, body: &impl FcEncode) -> Result<Vec<u8>> {
    let body = body.to_fc_bytes()?;
    let len = 2 + body.len();
    ensure!(len <= MAX_BP_FRAME_BYTES, "BP frame exceeds ceiling");
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&(len as u32).to_le_bytes());
    frame.extend_from_slice(&[16, tag]);
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Marks a malformed authentication frame, which only a misbehaving peer sends.
#[derive(Debug)]
pub(crate) struct AuthMisbehavior;

impl std::fmt::Display for AuthMisbehavior {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed BP authentication frame")
    }
}

/// Whether a failed [`BpLink::authenticate`] should count against the peer's host: a
/// malformed or oversized frame, or a proof whose live signature is not over this session.
///
/// Everything else is left out on purpose, because it can happen to an honest peer or
/// reflects this node's own state: a timeout, a peer without the capability, a clock outside
/// the allowed skew, a certificate that expired or was revoked, an issuer no longer in the
/// active schedule, and a local authority that is suspended or changing.
pub(crate) fn is_auth_misbehavior(err: &anyhow::Error) -> bool {
    err.downcast_ref::<AuthMisbehavior>().is_some()
        || err
            .downcast_ref::<super::auth::InvalidLiveSignature>()
            .is_some()
        || matches!(
            err.downcast_ref::<crate::p2p::P2pError>(),
            Some(crate::p2p::P2pError::FrameTooLarge { .. })
        )
}

fn decode<T: FcEncode + FcDecode>(bytes: &[u8], tag: u8) -> Result<T> {
    ensure!(
        bytes.len() <= MAX_BP_FRAME_BYTES && bytes.starts_with(&[16, tag]),
        "unexpected BP frame"
    );
    let parsed = T::from_fc_bytes(&bytes[2..])?;
    ensure!(
        parsed.to_fc_bytes()? == bytes[2..],
        "non-canonical BP frame"
    );
    Ok(parsed)
}

pub(crate) async fn wait_for_deadline(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

pub(crate) trait PreludeIo {
    async fn read(&mut self, timeout: Duration) -> Result<Vec<u8>>;
    async fn write(&mut self, frame: Vec<u8>, timeout: Duration) -> Result<()>;
}

impl PreludeIo for (&mut crate::p2p::P2pReadHalf, &mut crate::p2p::P2pWriteHalf) {
    async fn read(&mut self, timeout: Duration) -> Result<Vec<u8>> {
        Ok(self.0.recv_frame_payload(timeout).await?)
    }
    async fn write(&mut self, frame: Vec<u8>, timeout: Duration) -> Result<()> {
        Ok(self.1.send_raw_frame(&frame, timeout).await?)
    }
}

pub(crate) struct Link {
    service: Option<Arc<dyn BpTransport>>,
    published_id: Arc<AtomicU64>,
    ready: watch::Sender<bool>,
    outbound: mpsc::Sender<Arc<PrivatePacket>>,
    authorization: Option<watch::Receiver<bool>>,
    peer_node_id: Option<Checksum256>,
    producer: Option<Name>,
    tokens: u32,
    refill: Instant,
}

pub(crate) struct Output {
    service: Option<Arc<dyn BpTransport>>,
    id: Arc<AtomicU64>,
    queue: mpsc::Receiver<Arc<PrivatePacket>>,
    pace: SendPace,
    ready: watch::Receiver<bool>,
}

// A timed-out handshake can leave a blocking operation running. The permit lives
// in the worker so cancellation cannot release capacity until the operation exits.
async fn blocking_auth<T: Send + 'static>(
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    static JOBS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(32);
    let permit = JOBS.try_acquire().context("BP authentication is busy")?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await?
}

// If the async caller timed out before taking ownership, undo the registration.
// Tokio drops an unclaimed spawn_blocking result after the worker finishes.
struct AdmissionTicket {
    id: u64,
    service: Arc<dyn BpTransport>,
    authorization: Option<watch::Receiver<bool>>,
}
impl Drop for AdmissionTicket {
    fn drop(&mut self) {
        if self.authorization.is_some() {
            self.service.disconnected(self.id);
        }
    }
}

impl Link {
    pub(crate) fn new(service: Option<Arc<dyn BpTransport>>) -> (Self, Output) {
        // 16 maximum-size frames fit within the 256 KiB private extension queue.
        let (outbound, queue) = mpsc::channel(16);
        let published_id = Arc::new(AtomicU64::new(0));
        let (ready, ready_rx) = watch::channel(false);
        let out = Output {
            ready: ready_rx,
            pace: SendPace::new(Instant::now()),
            service: service.clone(),
            id: published_id.clone(),
            queue,
        };
        (
            Self {
                ready,
                service,
                published_id,
                outbound,
                authorization: None,
                peer_node_id: None,
                producer: None,
                tokens: 64,
                refill: Instant::now(),
            },
            out,
        )
    }

    /// Runs before attaching normal block/vote/transaction queues. An ordinary frame received
    /// during optional negotiation is returned to the normal reader unchanged.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn authenticate<I: PreludeIo>(
        &mut self,
        io: &mut I,
        mode: Mode,
        role: AuthRole,
        chain: Checksum256,
        local: Checksum256,
        peer: &HandshakeMessage,
        id: u64,
        expected: Option<Name>,
        endpoint: Option<&str>,
    ) -> Result<Option<Vec<u8>>> {
        if mode == Mode::Off || !supports(peer) {
            ensure!(
                mode != Mode::Required,
                "peer does not support required BP authentication"
            );
            return Ok(None);
        }
        let service = self
            .service
            .clone()
            .context("missing BP authentication service")?;
        let timeout = service.timeout();
        let allow_stale = mode == Mode::Required && expected.is_none();
        let mut ordinary = None;
        let mut unsafe_fallback = false;
        let exchange = async {
            let ours = AuthChallenge::fresh(now_ms())?;
            unsafe_fallback = true;
            io.write(payload(0, &ours)?, timeout).await?;
            unsafe_fallback = false;
            let raw = io
                .read(timeout + Duration::from_secs(1))
                .await
                .inspect_err(|_| unsafe_fallback = true)?;
            if raw.first() != Some(&16) {
                ordinary = Some(raw);
                bail!("expected BP challenge");
            }
            let theirs: AuthChallenge = decode(&raw, 0).context(AuthMisbehavior)?;
            theirs.validate(now_ms())?;
            let sending = AuthTranscript {
                signer_role: role,
                chain_id: chain,
                signer_node_id: local,
                verifier_node_id: peer.node_id,
                verifier_challenge_nonce: theirs.challenge_nonce,
                signer_challenge_nonce: ours.challenge_nonce,
            };
            let signer = Arc::clone(&service);
            let proof =
                blocking_auth(move || signer.prove(&sending, now_ms(), allow_stale)).await?;
            unsafe_fallback = true;
            io.write(payload(1, &proof)?, timeout).await?;
            unsafe_fallback = false;
            let raw = io
                .read(timeout + Duration::from_secs(1))
                .await
                .inspect_err(|_| unsafe_fallback = true)?;
            if raw.first() != Some(&16) {
                ordinary = Some(raw);
                bail!("expected BP proof");
            }
            let received: AuthProof = decode(&raw, 1).context(AuthMisbehavior)?;
            let receiving = AuthTranscript {
                signer_role: role.opposite(),
                chain_id: chain,
                signer_node_id: peer.node_id,
                verifier_node_id: local,
                verifier_challenge_nonce: ours.challenge_nonce,
                signer_challenge_nonce: theirs.challenge_nonce,
            };
            ensure!(
                expected.is_none_or(|p| p == received.producer),
                "BP producer does not match expected peer"
            );
            let verifier = Arc::clone(&service);
            let outbound = self.outbound.clone();
            let endpoint = endpoint.map(str::to_owned);
            let producer = received.producer;
            let mut ticket = blocking_auth(move || {
                verifier.verify(&receiving, &received, now_ms(), allow_stale)?;
                let authorization =
                    verifier.verified(id, &received, outbound, endpoint.as_deref(), allow_stale)?;
                Ok(AdmissionTicket {
                    id,
                    service: verifier,
                    authorization: Some(authorization),
                })
            })
            .await?;
            self.published_id.store(id, Ordering::Release);
            self.authorization = ticket.authorization.take();
            self.peer_node_id = Some(peer.node_id);
            self.producer = Some(producer);
            ensure!(
                self.current() && (allow_stale || service.private_current(id)),
                "BP authorization is no longer current"
            );
            self.ready.send_replace(true);
            Ok::<_, anyhow::Error>(())
        };
        match tokio::time::timeout(timeout, exchange).await {
            Ok(Ok(())) => Ok(None),
            _ if mode == Mode::Prefer && self.peer_node_id.is_none() && !unsafe_fallback => {
                // A stalled partial frame is owned by the cancel-safe reader. Resume it on the
                // normal session; the private packet gate remains closed.
                Ok(ordinary)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => bail!("BP authentication deadline expired"),
        }
    }

    fn authorized_session(&self) -> Option<(&dyn BpTransport, u64)> {
        let id = self.published_id.load(Ordering::Acquire);
        let rx = self.authorization.as_ref()?;
        (id != 0 && rx.has_changed().is_ok() && *rx.borrow())
            .then_some((self.service.as_deref()?, id))
    }

    fn current(&self) -> bool {
        self.authorized_session()
            .is_some_and(|(s, id)| s.current(id))
    }
    pub(crate) fn suppress_during_sync(&self, tag: Option<u32>) -> bool {
        self.peer_node_id.is_some()
            && needs_fresh_authority(tag)
            && !self
                .authorized_session()
                .is_some_and(|(s, id)| s.private_current(id))
    }

    pub(crate) fn producer(&self) -> Option<Name> {
        self.producer
    }
    pub(crate) fn blocks_only(&self) -> bool {
        self.peer_node_id.is_some() && self.service.as_ref().is_some_and(|s| s.blocks_only())
    }
    pub(crate) fn rehandshake(&self, peer: &HandshakeMessage) -> bool {
        self.peer_node_id.is_none_or(|node| {
            node == peer.node_id
                && supports(peer)
                && self
                    .authorized_session()
                    .is_some_and(|(s, id)| retained_session(s, id))
        })
    }
    pub(crate) fn set_healthy(&self, healthy: bool) {
        if let Some((s, id)) = self.authorized_session() {
            s.set_healthy(id, healthy);
        }
    }
    pub(crate) async fn revoked(&mut self) {
        let Some(rx) = &mut self.authorization else {
            return std::future::pending().await;
        };
        loop {
            if !*rx.borrow_and_update() || rx.changed().await.is_err() {
                return;
            }
        }
    }
    pub(crate) fn receive(&mut self, raw: &[u8]) -> Result<()> {
        ensure!(
            raw.len() > 2
                && raw.len() <= MAX_BP_FRAME_BYTES
                && raw[0] == 16
                && matches!(raw[1], 2 | 3),
            "invalid private data frame"
        );
        let (service, id) = self
            .authorized_session()
            .context("private frame on unauthenticated BP session")?;
        if !service.private_current(id) {
            // A stably authenticated block-sync link may cross a bounded fork transition
            // or a stale canonical head. Discard in-flight private data before FC decoding.
            ensure!(
                retained_session(service, id),
                "BP session is no longer authorized"
            );
            return Ok(());
        }
        let refill = self.refill.elapsed().as_secs() / 5;
        if refill > 0 {
            self.tokens = self.tokens.saturating_add(refill.min(64) as u32).min(64);
            self.refill += Duration::from_secs(5 * refill);
        }
        if self.tokens == 0 {
            return Ok(());
        }
        self.tokens -= 1;
        let packet = match raw.get(1) {
            Some(2) => PrivatePacket::Key(decode(raw, 2)?),
            Some(3) => PrivatePacket::Envelope(decode(raw, 3)?),
            _ => bail!("unexpected BP submessage"),
        };
        if let Some(s) = &self.service {
            s.received(self.published_id.load(Ordering::Acquire), packet);
        }
        Ok(())
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let id = self.published_id.swap(0, Ordering::AcqRel);
        if id != 0
            && let Some(s) = &self.service
        {
            s.disconnected(id);
        }
    }
}

/// Keep a small margin below the receiver's 64-packet burst, then match its refill
/// rate. A full roster fits in the first burst; continuous refreshes cannot exhaust it.
struct SendPace {
    credits: u32,
    refill: Instant,
}
impl SendPace {
    const BURST: u32 = 60;
    fn new(now: Instant) -> Self {
        Self {
            credits: Self::BURST,
            refill: now,
        }
    }
    fn delay(&mut self, now: Instant) -> Duration {
        let periods = now.duration_since(self.refill).as_secs() / 5;
        if periods > 0 {
            self.credits = self
                .credits
                .saturating_add(periods.min(u64::from(Self::BURST)) as u32)
                .min(Self::BURST);
            self.refill += Duration::from_secs(5 * periods);
        }
        if self.credits == 0 {
            (self.refill + Duration::from_secs(5)).saturating_duration_since(now)
        } else {
            Duration::ZERO
        }
    }
}
// Packed transactions, votes, peer gossip, transaction notices, PQ votes and topology
// reports are outside the block-sync protocol. The private extension has its own gate.
fn needs_fresh_authority(tag: Option<u32>) -> bool {
    matches!(tag, Some(8 | 9 | 12..=15))
}

impl Output {
    pub(crate) fn allows_ordinary_frame(&self, frame: &[u8]) -> bool {
        if !*self.ready.borrow() {
            return true;
        }
        let tag = frame
            .get(4..)
            .and_then(crate::p2p::NetMessage::peek_payload_tag)
            .map(|(tag, _)| tag);
        !needs_fresh_authority(tag)
            || self
                .service
                .as_deref()
                .is_some_and(|s| s.private_current(self.id.load(Ordering::Acquire)))
    }
    pub(crate) async fn next_frame(&mut self) -> Vec<u8> {
        if !*self.ready.borrow() && self.ready.wait_for(|ready| *ready).await.is_err() {
            return std::future::pending().await;
        }
        loop {
            // Wait before taking the packet. The priority writer may cancel this future
            // whenever a block or vote becomes ready.
            let delay = self.pace.delay(Instant::now());
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
                continue;
            }
            let Some(packet) = self.queue.recv().await else {
                break;
            };
            let id = self.id.load(Ordering::Acquire);
            if id == 0
                || !self
                    .service
                    .as_ref()
                    .is_some_and(|s| s.permit_packet(id, &packet))
            {
                continue;
            }
            let frame = match packet.as_ref() {
                PrivatePacket::Key(k) => payload(2, k),
                PrivatePacket::Envelope(e) => payload(3, e),
            };
            if let Ok(frame) = frame {
                self.pace.credits -= 1;
                return frame;
            }
        }
        std::future::pending().await
    }
}

const MAX_PENDING: usize = 32;
const MAX_TRACKED_ADDRESSES: usize = 4096;
#[derive(Default)]
pub(crate) struct PreauthBudget(Mutex<AdmissionState>);
#[derive(Default)]
struct AdmissionState {
    active: usize,
    addresses: HashMap<IpAddr, AddressBudget>,
    // Only idle addresses appear here, ordered by the time their last permit was dropped.
    idle: BTreeSet<(Instant, IpAddr)>,
}
struct AddressBudget {
    active: usize,
    credits: u8,
    refill: Instant,
    idle_since: Option<Instant>,
}
pub(crate) struct Permit {
    budget: Arc<PreauthBudget>,
    ip: IpAddr,
}
impl PreauthBudget {
    pub(crate) fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Permit> {
        let now = Instant::now();
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.active >= MAX_PENDING {
            return None;
        }
        if state.addresses.len() >= MAX_TRACKED_ADDRESSES && !state.addresses.contains_key(&ip) {
            let (since, old) = *state.idle.first()?;
            // Retain recent buckets until their full burst would be available again.
            if now.duration_since(since) < Duration::from_secs(3) {
                return None;
            }
            state.idle.pop_first();
            state.addresses.remove(&old);
        }
        let entry = state.addresses.entry(ip).or_insert(AddressBudget {
            active: 0,
            credits: 6,
            refill: now,
            idle_since: None,
        });
        let refill = now.duration_since(entry.refill).as_millis() / 500;
        if refill > 0 {
            entry.credits = entry.credits.saturating_add(refill.min(6) as u8).min(6);
            entry.refill += Duration::from_millis(500 * refill as u64);
        }
        if entry.active >= 4 || entry.credits == 0 {
            return None;
        }
        entry.active += 1;
        entry.credits -= 1;
        if let Some(since) = entry.idle_since.take() {
            state.idle.remove(&(since, ip));
        }
        state.active += 1;
        Some(Permit {
            budget: self.clone(),
            ip,
        })
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self
            .budget
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active -= 1;
        if let Some(entry) = state.addresses.get_mut(&self.ip) {
            entry.active -= 1;
            if entry.active == 0 {
                let now = Instant::now();
                entry.idle_since = Some(now);
                state.idle.insert((now, self.ip));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bp_peering::auth::{SentryIdentity, SentryPeeringCert};
    use crate::bp_peering::envelope::RecipientKey;
    use crate::p2p::{GoAwayReason, NetMessage, P2pClient};
    use crate::p2p_server::{InMemoryBlockProvider, P2pServer, P2pServerConfig, PeerRegistry};
    use antelope_crypto::PrivateKey;
    use antelope_primitives::{
        BlockSigningAuthority, BlockSigningAuthorityV0, KeyWeight, ProducerAuthority,
        ProducerAuthoritySchedule,
    };

    const CHAIN: Checksum256 = Checksum256([2; 32]);
    const T: Duration = Duration::from_secs(2);
    struct Fixture {
        identity: SentryIdentity,
        schedule: ProducerAuthoritySchedule,
        enabled: watch::Sender<bool>,
        received: Mutex<Vec<PrivatePacket>>,
        registered: AtomicU64,
        /// Sessions ever admitted. Unlike `registered`, a disconnect does not clear it.
        admitted: AtomicU64,
        held: std::sync::atomic::AtomicBool,
        stale: std::sync::atomic::AtomicBool,
        allow_stale: std::sync::atomic::AtomicBool,
    }

    impl Fixture {
        fn admits(&self, allow_stale: bool) -> bool {
            !self.held.load(Ordering::Acquire)
                && (allow_stale || !self.stale.load(Ordering::Acquire))
        }
        fn new(name: u8) -> Arc<Self> {
            let issuer = PrivateKey::from_k1_bytes([9; 32]).unwrap();
            let key = PrivateKey::from_r1_bytes([name; 32]).unwrap();
            let producer = Name(name.into());
            let now = now_ms();
            let mut cert = SentryPeeringCert {
                version: 1,
                chain_id_prefix: [2; 8],
                producer,
                sentry_peering_pubkey: key.public_key(),
                not_before_ms: now - 1000,
                not_after_ms: now + 60000,
                cert_seq: 1,
                revoked_before_seq: 0,
                issuer_kind: 0,
                signatures: vec![],
            };
            cert.signatures
                .push(issuer.sign_digest(&cert.digest(&CHAIN).unwrap()).unwrap());
            let dir = tempfile::tempdir().unwrap();
            let (cp, kp) = (dir.path().join("cert"), dir.path().join("key"));
            std::fs::write(&cp, cert.to_fc_bytes().unwrap()).unwrap();
            std::fs::write(&kp, key.to_pvt_string()).unwrap();
            let schedule = ProducerAuthoritySchedule {
                version: 1,
                producers: [1, 2]
                    .map(|name| ProducerAuthority {
                        producer_name: Name(name),
                        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                            threshold: 1,
                            keys: vec![KeyWeight {
                                key: issuer.public_key(),
                                weight: 1,
                            }],
                        }),
                    })
                    .to_vec(),
            };
            Arc::new(Self {
                identity: SentryIdentity::load(&cp, &kp).unwrap(),
                schedule,
                enabled: watch::channel(true).0,
                received: Mutex::new(Vec::new()),
                registered: AtomicU64::new(0),
                admitted: AtomicU64::new(0),
                held: false.into(),
                stale: false.into(),
                allow_stale: false.into(),
            })
        }
        fn key_packet(&self) -> SignedBpPeeringKey {
            let now = now_ms();
            SignedBpPeeringKey::sign(
                &CHAIN,
                1,
                RecipientKey {
                    producer: self.identity.cert().producer,
                    key_epoch: 4,
                    peering_x25519_pk: [9; 32],
                },
                now,
                now + 30_000,
                |d| self.identity.sign(d),
            )
            .unwrap()
        }
    }
    impl BpTransport for Fixture {
        fn outbound_policy(&self, _: &str) -> (Mode, Option<Name>) {
            (Mode::Required, None)
        }
        fn timeout(&self) -> Duration {
            T
        }
        fn blocks_only(&self) -> bool {
            true
        }
        fn prove(&self, t: &AuthTranscript, now: u64, allow_stale: bool) -> Result<AuthProof> {
            ensure!(self.admits(allow_stale), "authority suspended");
            self.identity.prove(t, 4, [9; 32], now)
        }
        fn verify(
            &self,
            t: &AuthTranscript,
            proof: &AuthProof,
            now: u64,
            allow_stale: bool,
        ) -> Result<()> {
            ensure!(self.admits(allow_stale), "authority suspended");
            proof.verify(t, &self.schedule, now, 0)
        }
        fn verified(
            &self,
            id: u64,
            _: &AuthProof,
            tx: mpsc::Sender<Arc<PrivatePacket>>,
            _: Option<&str>,
            allow_stale: bool,
        ) -> Result<watch::Receiver<bool>> {
            ensure!(self.admits(allow_stale), "authority suspended");
            self.registered.store(id, Ordering::Release);
            self.admitted.fetch_add(1, Ordering::AcqRel);
            self.allow_stale.store(allow_stale, Ordering::Release);
            tx.try_send(Arc::new(PrivatePacket::Key(self.key_packet())))?;
            Ok(self.enabled.subscribe())
        }
        fn current(&self, id: u64) -> bool {
            self.registered.load(Ordering::Acquire) == id
                && *self.enabled.borrow()
                && self.admits(self.allow_stale.load(Ordering::Acquire))
        }
        fn private_current(&self, id: u64) -> bool {
            self.current(id) && !self.stale.load(Ordering::Acquire)
        }
        fn temporarily_suspended(&self, id: u64) -> bool {
            self.held.load(Ordering::Acquire)
                && self.registered.load(Ordering::Acquire) == id
                && *self.enabled.borrow()
        }
        fn received(&self, _: u64, p: PrivatePacket) {
            self.received.lock().unwrap().push(p);
        }
        fn set_healthy(&self, _: u64, _: bool) {}
        fn disconnected(&self, _: u64) {
            self.registered.store(0, Ordering::Release);
        }
    }
    async fn server(mode: Mode, fixture: Arc<Fixture>) -> crate::p2p_server::P2pServerHandle {
        server_with_node_id(mode, fixture, None).await
    }
    async fn server_with_node_id(
        mode: Mode,
        fixture: Arc<Fixture>,
        node_id: Option<Checksum256>,
    ) -> crate::p2p_server::P2pServerHandle {
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), CHAIN);
        cfg.bp_auth_mode = mode;
        if let Some(node_id) = node_id {
            cfg.node_id = node_id;
        }
        let registry = Arc::new(PeerRegistry::new());
        registry.set_bp_transport(fixture).unwrap();
        P2pServer::bind_with_registry(cfg, Arc::new(InMemoryBlockProvider::new(CHAIN)), registry)
            .await
            .unwrap()
            .0
    }
    async fn client(addr: std::net::SocketAddr, id: Checksum256) -> P2pClient {
        P2pClient::connect_full_node_with_node_id(&addr.to_string(), id, T, 8 * 1024 * 1024)
            .await
            .unwrap()
    }

    /// A party with no credential dials two listeners, claims each one's node ID to the
    /// other, and passes each listener's challenge and proof to the other. The proofs are
    /// genuine, so only the signer's role tells a listener that its peer did not make one.
    #[tokio::test]
    async fn proofs_relayed_between_two_listeners_admit_neither_session() {
        let (producer_a, producer_b) = (Fixture::new(1), Fixture::new(2));
        let (node_a, node_b) = (Checksum256([0xA1; 32]), Checksum256([0xB2; 32]));
        let listener_a =
            server_with_node_id(Mode::Required, producer_a.clone(), Some(node_a)).await;
        let listener_b =
            server_with_node_id(Mode::Required, producer_b.clone(), Some(node_b)).await;

        let mut halves = Vec::new();
        for (listener, claimed) in [(&listener_a, node_b), (&listener_b, node_a)] {
            let mut relay = client(listener.local_addr(), claimed).await;
            relay.enable_bp_auth();
            relay
                .handshake(
                    CHAIN,
                    0,
                    Checksum256::default(),
                    0,
                    Checksum256::default(),
                    T,
                )
                .await
                .unwrap();
            halves.push(relay.into_split());
        }
        let (mut from_b, mut to_b) = halves.pop().unwrap();
        let (mut from_a, mut to_a) = halves.pop().unwrap();
        let frame = |payload: &[u8]| {
            let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(payload);
            frame
        };
        // Tag 0 is the challenge, tag 1 the proof.
        for tag in [0u8, 1] {
            let a = from_a.recv_frame_payload(T).await.unwrap();
            let b = from_b.recv_frame_payload(T).await.unwrap();
            assert!(a.starts_with(&[16, tag]) && b.starts_with(&[16, tag]));
            to_a.send_raw_frame(&frame(&b), T).await.unwrap();
            to_b.send_raw_frame(&frame(&a), T).await.unwrap();
        }
        for reader in [&mut from_a, &mut from_b] {
            // The listener must refuse: either its authentication go-away arrives, or it
            // has already closed the socket. A timeout or any other frame is not a refusal.
            match reader.recv_frame_payload(T).await {
                Ok(bye) => assert!(matches!(
                    NetMessage::decode_payload(&bye).unwrap(),
                    NetMessage::GoAway(go) if go.reason == GoAwayReason::Authentication
                )),
                Err(crate::p2p::P2pError::Closed) => {}
                Err(crate::p2p::P2pError::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(other) => panic!("listener did not refuse the relayed proof: {other:?}"),
            }
        }
        for (producer, listener) in [(&producer_a, &listener_a), (&producer_b, &listener_b)] {
            assert_eq!(producer.admitted.load(Ordering::Acquire), 0);
            assert_eq!(producer.registered.load(Ordering::Acquire), 0);
            assert!(producer.received.lock().unwrap().is_empty());
            assert_eq!(listener.peer_count(), 0);
        }
    }

    /// A listener that requires authentication is handed its own proof back. The proof cannot verify, and the dialer's host must then be refused at
    /// accept time: without that, each attempt costs the listener a signature and a
    /// verification and costs the dialer one reconnect.
    #[tokio::test]
    async fn a_proof_that_does_not_verify_starts_the_hosts_cooldown() {
        let producer = Fixture::new(1);
        let mut cfg = P2pServerConfig::for_chain("127.0.0.1:0".parse().unwrap(), CHAIN);
        cfg.bp_auth_mode = Mode::Required;
        cfg.inbound_admission = crate::p2p_admission::InboundAdmissionConfig {
            max_peers_per_host: 0,
            cooldown: Duration::from_secs(60),
            cooldown_max: Duration::from_secs(60),
            limit_loopback: true,
        };
        let registry = Arc::new(PeerRegistry::new());
        registry.set_bp_transport(producer.clone()).unwrap();
        let listener = P2pServer::bind_with_registry(
            cfg,
            Arc::new(InMemoryBlockProvider::new(CHAIN)),
            registry,
        )
        .await
        .unwrap()
        .0;
        let addr = listener.local_addr();
        let refused = || async move {
            let Ok(mut raw) = tokio::net::TcpStream::connect(addr).await else {
                return true;
            };
            let mut byte = [0u8; 1];
            tokio::time::timeout(
                Duration::from_millis(300),
                tokio::io::AsyncReadExt::read(&mut raw, &mut byte),
            )
            .await
            .is_ok()
        };
        assert!(!refused().await, "a host with no strike is admitted");

        let mut dialer = client(addr, Checksum256([0xC3; 32])).await;
        dialer.enable_bp_auth();
        dialer
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut from, mut to) = dialer.into_split();
        let frame = |payload: &[u8]| {
            let mut frame = (payload.len() as u32).to_le_bytes().to_vec();
            frame.extend_from_slice(payload);
            frame
        };
        // Answer the listener's challenge with a fresh one of our own, so that it signs.
        let challenge = from.recv_frame_payload(T).await.unwrap();
        assert!(challenge.starts_with(&[16, 0]));
        let ours = AuthChallenge::fresh(now_ms()).unwrap();
        to.send_raw_frame(&payload(0, &ours).unwrap(), T)
            .await
            .unwrap();
        // Hand the listener's own proof back to it. It is a genuine proof, signed for the
        // listener role, so it cannot verify as a dialer's.
        let proof = from.recv_frame_payload(T).await.unwrap();
        assert!(proof.starts_with(&[16, 1]));
        to.send_raw_frame(&frame(&proof), T).await.unwrap();
        // Wait for the listener to finish with the connection.
        while from.recv_frame_payload(T).await.is_ok() {}
        assert_eq!(producer.admitted.load(Ordering::Acquire), 0);
        assert!(refused().await, "the host is refused after a failed proof");
    }

    #[test]
    fn only_marked_authentication_failures_count_against_the_host() {
        let marked = anyhow::anyhow!("bad signature").context(AuthMisbehavior);
        assert!(is_auth_misbehavior(&marked));
        assert!(is_auth_misbehavior(&marked.context("outer context")));
        let oversized = anyhow::Error::from(crate::p2p::P2pError::FrameTooLarge { len: 9, max: 8 });
        assert!(is_auth_misbehavior(&oversized));
        // A genuine proof checked against another session's transcript is marked. The same
        // proof outside the allowed clock skew, or checked while the local authority is
        // suspended, is not: neither says anything about the peer.
        let (signer, verifier) = (Fixture::new(1), Fixture::new(2));
        let transcript = |signer_role| AuthTranscript {
            signer_role,
            chain_id: CHAIN,
            signer_node_id: Checksum256([3; 32]),
            verifier_node_id: Checksum256([7; 32]),
            verifier_challenge_nonce: [8; 32],
            signer_challenge_nonce: [9; 32],
        };
        let now = now_ms();
        let proof = signer
            .prove(&transcript(AuthRole::Dialer), now, false)
            .unwrap();
        let other_session = verifier
            .verify(&transcript(AuthRole::Listener), &proof, now, false)
            .unwrap_err();
        assert!(is_auth_misbehavior(&other_session), "{other_session:#}");
        let skewed = verifier
            .verify(
                &transcript(AuthRole::Dialer),
                &proof,
                now + 3_600_000,
                false,
            )
            .unwrap_err();
        assert!(!is_auth_misbehavior(&skewed), "{skewed:#}");
        verifier.stale.store(true, Ordering::Release);
        let suspended = verifier
            .verify(&transcript(AuthRole::Dialer), &proof, now, false)
            .unwrap_err();
        assert!(!is_auth_misbehavior(&suspended), "{suspended:#}");

        for honest in [
            anyhow::anyhow!("peer does not support required BP authentication"),
            anyhow::anyhow!("BP authentication deadline expired"),
            anyhow::Error::from(crate::p2p::P2pError::Closed),
        ] {
            assert!(!is_auth_misbehavior(&honest), "{honest:#}");
        }
    }

    #[test]
    fn proof_verifies_only_for_the_role_that_signed_it() {
        let (signer, verifier) = (Fixture::new(1), Fixture::new(2));
        let transcript = |signer_role| AuthTranscript {
            signer_role,
            chain_id: CHAIN,
            signer_node_id: Checksum256([3; 32]),
            verifier_node_id: Checksum256([7; 32]),
            verifier_challenge_nonce: [8; 32],
            signer_challenge_nonce: [9; 32],
        };
        for role in [AuthRole::Dialer, AuthRole::Listener] {
            let proof = signer.prove(&transcript(role), now_ms(), false).unwrap();
            verifier
                .verify(&transcript(role), &proof, now_ms(), false)
                .unwrap();
            assert!(
                verifier
                    .verify(&transcript(role.opposite()), &proof, now_ms(), false)
                    .is_err()
            );
        }
    }

    #[test]
    fn only_the_current_capability_token_negotiates_the_prelude() {
        let mut hs = HandshakeMessage::new_full_node(
            CHAIN,
            Checksum256([3; 32]),
            0,
            Checksum256::default(),
            0,
            Checksum256::default(),
            1,
        );
        for (agent, expected) in [
            ("node (+bpauth2)", true),
            ("node (+topo1,bpauth2)", true),
            // The retired prelude signed a transcript without the signer's role.
            ("node (+bpauth1)", false),
            ("node (+topo1,bpauth1)", false),
            ("node", false),
        ] {
            hs.agent = agent.to_owned();
            assert_eq!(supports(&hs), expected, "{agent}");
        }
    }

    #[tokio::test]
    async fn loopback_mutual_proofs_enable_private_frames_and_revocation_closes_session() {
        let remote = Fixture::new(1);
        let local = Fixture::new(2);
        let server = server(Mode::Required, remote.clone()).await;
        let node = Checksum256([3; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, mut out) = Link::new(Some(local.clone()));
        link.authenticate(
            &mut (&mut reader, &mut writer),
            Mode::Required,
            AuthRole::Dialer,
            CHAIN,
            node,
            &hs,
            99,
            Some(Name(1)),
            None,
        )
        .await
        .unwrap();
        assert_eq!(link.producer(), Some(Name(1)));
        let payload = reader.recv_frame_payload(T).await.unwrap();
        link.receive(&payload).unwrap();
        assert!(
            matches!(&local.received.lock().unwrap()[..],[PrivatePacket::Key(k)] if k.body.producer == Name(1))
        );
        writer
            .send_raw_frame(&tokio::time::timeout(T, out.next_frame()).await.unwrap(), T)
            .await
            .unwrap();
        tokio::time::timeout(T, async {
            while remote.received.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(server.peer_count(), 1);
        remote.enabled.send_replace(false);
        let bye = reader.recv_frame_payload(T).await.unwrap();
        assert!(
            matches!(NetMessage::decode_payload(&bye).unwrap(),NetMessage::GoAway(go) if go.reason==GoAwayReason::Authentication)
        );
        assert!(reader.recv_frame_payload(T).await.is_err());
        assert_eq!(server.peer_count(), 0);
    }

    #[tokio::test]
    async fn required_link_syncs_while_stale_and_survives_a_bounded_fork_hold() {
        let remote = Fixture::new(1);
        let local = Fixture::new(2);
        local.stale.store(true, Ordering::Release);
        let server = server(Mode::Required, remote).await;
        let node = Checksum256([3; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, mut out) = Link::new(Some(local.clone()));
        link.authenticate(
            &mut (&mut reader, &mut writer),
            Mode::Required,
            AuthRole::Dialer,
            CHAIN,
            node,
            &hs,
            99,
            None,
            Some("pinned"),
        )
        .await
        .unwrap();
        let key = reader.recv_frame_payload(T).await.unwrap();
        assert!(link.current());
        assert!(link.rehandshake(&hs));
        assert!(link.receive(&key).is_ok());
        for tag in [8, 9, 12, 13, 14, 15] {
            assert!(link.suppress_during_sync(Some(tag)));
            assert!(!out.allows_ordinary_frame(&[1, 0, 0, 0, tag as u8]));
        }
        assert!(!link.suppress_during_sync(Some(7)));
        assert!(out.allows_ordinary_frame(&[1, 0, 0, 0, 7]));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), out.next_frame())
                .await
                .is_err()
        );
        local.held.store(true, Ordering::Release);
        assert!(!link.current());
        assert!(link.rehandshake(&hs));
        let mut changed = hs.clone();
        changed.node_id = node;
        assert!(!link.rehandshake(&changed));
        changed = hs.clone();
        changed.agent = "ordinary".into();
        assert!(!link.rehandshake(&changed));
        assert!(link.receive(&key).is_ok());
        assert!(link.receive(&[16, 0, 1]).is_err());
        let (mut unattached, _) = Link::new(Some(local.clone()));
        assert!(unattached.receive(&key).is_err());
        assert!(local.received.lock().unwrap().is_empty());

        local.stale.store(false, Ordering::Release);
        local.held.store(false, Ordering::Release);
        assert!(link.rehandshake(&hs));
        assert!(out.allows_ordinary_frame(&[1, 0, 0, 0, 8]));
        link.receive(&key).unwrap();
        assert_eq!(local.received.lock().unwrap().len(), 1);

        local.held.store(true, Ordering::Release);
        local.enabled.send_replace(false);
        assert!(!link.rehandshake(&hs));
        assert!(link.receive(&key).is_err());
    }

    #[tokio::test]
    async fn autopeering_candidate_cannot_authenticate_against_stale_authority() {
        let remote = Fixture::new(1);
        let local = Fixture::new(2);
        local.stale.store(true, Ordering::Release);
        let server = server(Mode::Required, remote).await;
        let node = Checksum256([4; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, _) = Link::new(Some(local.clone()));
        assert!(
            link.authenticate(
                &mut (&mut reader, &mut writer),
                Mode::Required,
                AuthRole::Dialer,
                CHAIN,
                node,
                &hs,
                99,
                Some(Name(1)),
                Some("managed")
            )
            .await
            .is_err()
        );
        assert!(link.producer().is_none());
        assert_eq!(local.registered.load(Ordering::Acquire), 0);
    }
    #[tokio::test]
    async fn ordinary_spring_peer_requires_no_extension_on_prefer_listener() {
        let server = server(Mode::Prefer, Fixture::new(1)).await;
        let mut client = client(server.local_addr(), Checksum256([4; 32])).await;
        client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let ping = crate::p2p::TimeMessage {
            org: 0,
            rec: 0,
            xmt: 321,
            dst: 0,
        };
        client
            .send_message(&NetMessage::Time(ping), T)
            .await
            .unwrap();
        assert!(
            matches!(client.recv_message(T).await.unwrap(),NetMessage::Time(pong) if pong.org==321)
        );
    }

    #[tokio::test]
    async fn ordinary_spring_peer_cannot_join_required_listener() {
        let server = server(Mode::Required, Fixture::new(1)).await;
        let mut client = client(server.local_addr(), Checksum256([4; 32])).await;
        client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        assert!(
            matches!(client.recv_message(T).await.unwrap(),NetMessage::GoAway(go) if go.reason==GoAwayReason::Authentication)
        );
        assert_eq!(server.peer_count(), 0);
    }

    #[test]
    fn private_sender_keeps_a_burst_margin_and_matches_the_receivers_refill() {
        let start = Instant::now();
        let mut pace = SendPace::new(start);
        for _ in 0..SendPace::BURST {
            assert_eq!(pace.delay(start), Duration::ZERO);
            pace.credits -= 1;
        }
        assert_eq!(
            pace.delay(start + Duration::from_secs(4)),
            Duration::from_secs(1)
        );
        assert_eq!(pace.delay(start + Duration::from_secs(5)), Duration::ZERO);
        assert_eq!(pace.credits, 1);
        assert_eq!(pace.delay(start + Duration::from_secs(600)), Duration::ZERO);
        assert_eq!(pace.credits, SendPace::BURST);
    }

    #[test]
    fn preauth_slots_and_burst_credits_are_independent() {
        let b = Arc::new(PreauthBudget::default());
        let ip = IpAddr::from([127, 0, 0, 1]);
        let first: Vec<_> = (0..4).map(|_| b.admit(ip).unwrap()).collect();
        assert!(b.admit(ip).is_none());
        drop(first);
        drop(b.admit(ip).unwrap());
        drop(b.admit(ip).unwrap());
        assert!(b.admit(ip).is_none());
        let active: Vec<_> = (2..34)
            .map(|n| b.admit(IpAddr::from([127, 0, 0, n])).unwrap())
            .collect();
        assert!(b.admit(IpAddr::from([127, 0, 0, 35])).is_none());
        drop(active);
        assert!(b.admit(IpAddr::from([127, 0, 0, 35])).is_some());
    }

    #[tokio::test]
    async fn draining_keeps_the_old_claim_until_its_last_charged_write_completes() {
        use crate::p2p_server::{InboundPeerControl, PeerGossipPolicy, PeerQueue};
        let reg = Arc::new(PeerRegistry::new());
        let node = Checksum256([3; 32]);
        let id = reg.allocate_session_id();
        let guard = reg
            .claim_outbound_session(id, node, Some(Name(1)), true)
            .unwrap();
        let (cons, mut reader) = PeerQueue::channel(4, 512);
        let (tx, _) = PeerQueue::channel(4, 512);
        let (control, _) = InboundPeerControl::with_close_receiver();
        guard.attach_queues(
            "127.0.0.1:41".parse().unwrap(),
            cons,
            tx,
            PeerGossipPolicy::full(),
            control,
            true,
        );
        assert_eq!(reg.broadcast_consensus_frame_except(vec![1], None, None), 1);
        let queue = reg.begin_bp_drain(id).unwrap();
        assert!(reg.contains_node_id(&node));
        assert_eq!(reg.broadcast_consensus_frame_except(vec![2], None, None), 0);
        let write = reader.recv().await.unwrap();
        assert_eq!(queue.queued_bytes(), 1);
        drop(write);
        tokio::time::timeout(T, queue.drained()).await.unwrap();
        drop(guard);
        assert!(!reg.contains_node_id(&node));
    }

    #[tokio::test]
    async fn a_required_candidate_must_prove_the_expected_account() {
        let server = server(Mode::Required, Fixture::new(1)).await;
        let local = Fixture::new(2);
        let node = Checksum256([4; 32]);
        let mut client = client(server.local_addr(), node).await;
        client.enable_bp_auth();
        let hs = client
            .handshake(
                CHAIN,
                0,
                Checksum256::default(),
                0,
                Checksum256::default(),
                T,
            )
            .await
            .unwrap();
        let (mut reader, mut writer) = client.into_split();
        let (mut link, _) = Link::new(Some(local.clone()));
        let res = link
            .authenticate(
                &mut (&mut reader, &mut writer),
                Mode::Required,
                AuthRole::Dialer,
                CHAIN,
                node,
                &hs,
                99,
                Some(Name(3)),
                None,
            )
            .await;
        assert!(res.unwrap_err().to_string().contains("expected peer"));
        assert_eq!(local.registered.load(Ordering::Acquire), 0);
        assert!(link.producer().is_none());
    }

    #[test]
    fn overlap_is_limited_to_one_same_producer_verified_candidate() {
        let reg = Arc::new(PeerRegistry::new());
        let node = Checksum256([3; 32]);
        let claim =
            |p, overlap| reg.claim_outbound_session(reg.allocate_session_id(), node, p, overlap);
        let first = claim(Some(Name(1)), false).unwrap();
        assert!(claim(Some(Name(2)), true).is_none());
        assert!(claim(None, true).is_none());
        assert!(claim(Some(Name(1)), false).is_none());
        let second = claim(Some(Name(1)), true).unwrap();
        assert!(claim(Some(Name(1)), true).is_none());
        drop(first);
        assert!(reg.contains_node_id(&node));
        drop(second);
        assert!(!reg.contains_node_id(&node));
    }
}

//! Coordinates verified sessions. A single worker processes encrypted announcements;
//! the chain writer only publishes immutable schedule snapshots.
use super::{
    BpOptions,
    auth::{AuthProof, AuthTranscript, BpPeeringAuth, SentryIdentity, SentryPeeringCert},
    envelope::{
        BpEndpoint, BpEndpointAnnouncement, LocalPeeringKey, RecipientKey, SignedBpPeeringKey,
        WireEncryptedBpEnvelope,
    },
    reconcile::View,
    store::Store,
    transport::{BpTransport, Mode, PrivatePacket},
};
use antelope_primitives::{
    BlockSigningAuthority, Checksum256, FcEncode, Name, ProducerAuthoritySchedule,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::{Deref, DerefMut},
    path::Path,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, Weak,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc as async_queue, watch};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
// Private peering follows a live canonical chain. Wall-clock age continues to increase
// while the writer is idle, so a stalled node loses authority without another block.
const MAX_CANONICAL_HEAD_AGE_MS: u64 = 30_000;
const MAX_FUTURE_HEAD_MS: u64 = 5_000;
const MAX_FORK_HOLD: Duration = Duration::from_secs(2);
const COMPLETED: u8 = 1;
const FORKING: u8 = 2;

#[derive(Default)]
struct Membership {
    canonical_head_ms: AtomicU64,
    status: AtomicU8,
    hold_until: OnceLock<Instant>,
    active: ProducerAuthoritySchedule,
    pending: Option<ProducerAuthoritySchedule>,
    epoch: u64,
}
impl Membership {
    fn fresh_at(&self, now: u64) -> bool {
        let head = self.canonical_head_ms.load(Ordering::Acquire);
        self.recoverable() && Self::head_is_fresh(head, now)
    }
    fn recoverable(&self) -> bool {
        self.status.load(Ordering::Acquire) == COMPLETED
    }
    fn held_at(&self, time: Instant, now: u64) -> bool {
        self.status.load(Ordering::Acquire) == FORKING
            && self.hold_until.get().is_some_and(|end| time < *end)
            && Self::head_is_fresh(self.canonical_head_ms.load(Ordering::Acquire), now)
    }
    fn start_fork(&self, time: Instant, now: u64) {
        if self.fresh_at(now) {
            let end = self
                .canonical_head_ms
                .load(Ordering::Acquire)
                .saturating_add(MAX_CANONICAL_HEAD_AGE_MS);
            let remaining = Duration::from_millis(end.saturating_sub(now)).min(MAX_FORK_HOLD);
            let _ = self.hold_until.set(time + remaining);
        }
        self.status.store(FORKING, Ordering::Release);
    }
    fn holds_credential(
        &self,
        cert: &SentryPeeringCert,
        authority: &BlockSigningAuthority,
        floors: &BTreeMap<Name, u64>,
        now: u64,
    ) -> bool {
        cert_current(cert, floors, now)
            && self.matches(cert.producer, authority)
            && self.held_at(Instant::now(), now)
    }
    fn head_is_fresh(head: u64, now: u64) -> bool {
        head != 0
            && head <= now.saturating_add(MAX_FUTURE_HEAD_MS)
            && now.saturating_sub(head) <= MAX_CANONICAL_HEAD_AGE_MS
    }
    fn set_head(&self, timestamp_ms: u64) {
        self.canonical_head_ms
            .store(timestamp_ms, Ordering::Release);
    }
    fn schedules(&self) -> impl Iterator<Item = &ProducerAuthoritySchedule> {
        std::iter::once(&self.active).chain(self.pending.iter())
    }
    fn names(&self) -> BTreeSet<Name> {
        self.schedules()
            .flat_map(|s| s.producers.iter().map(|p| p.producer_name))
            .collect()
    }
    fn matches(&self, name: Name, authority: &BlockSigningAuthority) -> bool {
        self.schedules().any(|s| {
            s.producers
                .iter()
                .any(|p| p.producer_name == name && &p.authority == authority)
        })
    }
    fn supports_for_sync(&self, name: Name, authority: &BlockSigningAuthority) -> bool {
        self.recoverable() && self.matches(name, authority)
    }
    fn verify(
        &self,
        name: Name,
        check: impl FnMut(&ProducerAuthoritySchedule) -> Result<()>,
    ) -> Result<BlockSigningAuthority> {
        self.verify_while(name, check, |m| m.fresh_at(now_ms()))
    }
    fn verify_for_sync(
        &self,
        name: Name,
        check: impl FnMut(&ProducerAuthoritySchedule) -> Result<()>,
    ) -> Result<BlockSigningAuthority> {
        self.verify_while(name, check, Self::recoverable)
    }
    fn verify_while(
        &self,
        name: Name,
        mut check: impl FnMut(&ProducerAuthoritySchedule) -> Result<()>,
        permitted: impl Fn(&Self) -> bool,
    ) -> Result<BlockSigningAuthority> {
        ensure!(permitted(self), "canonical BP authority unavailable");
        // A forged or malformed credential fails the same way under every schedule. Keep
        // that error, so the caller can still tell it from a credential that merely does
        // not match a current schedule.
        let mut misbehavior = None;
        for schedule in self.schedules() {
            if let Some(p) = schedule.producers.iter().find(|p| p.producer_name == name) {
                match check(schedule) {
                    Ok(()) if permitted(self) => return Ok(p.authority.clone()),
                    Ok(()) => {}
                    Err(err) if super::auth::is_forged_or_malformed(&err) => {
                        misbehavior = Some(err);
                    }
                    Err(_) => {}
                }
            }
        }
        const UNSATISFIED: &str = "BP credential does not satisfy a current producer authority";
        match misbehavior {
            Some(err) => Err(err.context(UNSATISFIED)),
            None => anyhow::bail!(UNSATISFIED),
        }
    }
}
#[derive(Clone)]
struct Credential {
    cert: SentryPeeringCert,
    authority: BlockSigningAuthority,
}
fn cert_current(cert: &SentryPeeringCert, floors: &BTreeMap<Name, u64>, now: u64) -> bool {
    cert.not_before_ms <= now.saturating_add(30_000)
        && now <= cert.not_after_ms
        && cert.cert_seq >= floors.get(&cert.producer).copied().unwrap_or(0)
}

fn verify_authority(
    m: &Membership,
    producer: Name,
    allow_stale: bool,
    check: impl FnMut(&ProducerAuthoritySchedule) -> Result<()>,
) -> Result<BlockSigningAuthority> {
    if allow_stale {
        m.verify_for_sync(producer, check)
    } else {
        m.verify(producer, check)
    }
}
impl Credential {
    fn sync_valid(&self, m: &Membership, floors: &BTreeMap<Name, u64>, now: u64) -> bool {
        cert_current(&self.cert, floors, now)
            && m.supports_for_sync(self.cert.producer, &self.authority)
    }
    fn valid(&self, m: &Membership, floors: &BTreeMap<Name, u64>, now: u64) -> bool {
        m.fresh_at(now) && self.sync_valid(m, floors, now)
    }
}
/// Replay requests coalesce behind the current scan; repeated peer key rotations
/// cannot reset a slow writer before it has covered its original roster.
#[derive(Default)]
struct CacheReplay {
    through: Option<u64>,
    earliest: Option<Instant>,
}
impl CacheReplay {
    fn request(&mut self, serial: u64) {
        self.through.get_or_insert(serial);
    }
    fn start_if_ready(&mut self, cursor: &mut u64, dispatch: &Dispatch, now: Instant) {
        use std::ops::Bound::{Excluded, Included};
        let Some(through) = self.through else { return };
        if self.earliest.is_some_and(|when| now < when) {
            return;
        }
        if *cursor < through
            && dispatch
                .ordered
                .range((Excluded(*cursor), Included(through)))
                .next()
                .is_some()
        {
            return;
        }
        *cursor = 0;
        self.through = None;
        self.earliest = Some(now + Duration::from_secs(30));
    }
}
struct Session {
    allow_stale: bool,
    fresh_proof: bool,
    dispatch_cursor: u64,
    replay: CacheReplay,
    observed_key: (u64, u32, [u8; 32]),
    credential: Credential,
    out: async_queue::Sender<Arc<PrivatePacket>>,
    valid: watch::Sender<bool>,
    endpoint: Option<String>,
    activity: Arc<SessionActivity>,
}
impl Session {
    fn observe_recipient_key(&mut self, key: RecipientKey, cert: &SentryPeeringCert, serial: u64) {
        // A relay may know the key before its issuer sends it to us. The trigger is
        // the first direct observation of a new signed generation on this socket.
        if cert != &self.credential.cert
            || key.producer != cert.producer
            || (cert.revoked_before_seq, key.key_epoch)
                <= (self.observed_key.0, self.observed_key.1)
        {
            return;
        }
        if key.peering_x25519_pk != self.observed_key.2 {
            self.replay.request(serial);
        }
        self.observed_key = (
            cert.revoked_before_seq,
            key.key_epoch,
            key.peering_x25519_pk,
        );
    }
    fn revoke(&self) {
        self.activity.disconnect();
        self.valid.send_replace(false);
    }
}
#[derive(Clone)]
struct KeyEntry {
    packet: SignedBpPeeringKey,
    key: RecipientKey,
    credential: Credential,
}
struct Publication {
    packet: WireEncryptedBpEnvelope,
    credential: Credential,
    opened: Option<BpEndpointAnnouncement>,
}
// Authority to retain only an already healthy socket during a recipient-key refresh.
#[derive(Clone)]
struct EndpointLease {
    credential: Credential,
    expires_at: u64,
}
impl EndpointLease {
    fn valid(&self, m: &Membership, floors: &BTreeMap<Name, u64>, now: u64) -> bool {
        self.expires_at > now && self.credential.valid(m, floors, now)
    }
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum CachedRecord {
    Key(Name),
    Envelope(Name),
}
impl CachedRecord {
    fn producer(self) -> Name {
        match self {
            Self::Key(n) | Self::Envelope(n) => n,
        }
    }
}

/// One reference to each latest relayable record. A slow peer retains a cursor, never a
/// private backlog of envelope bodies. Replacing a record moves it to the end of the log.
#[derive(Default)]
struct Dispatch {
    serial: u64,
    latest: BTreeMap<CachedRecord, u64>,
    ordered: BTreeMap<u64, (CachedRecord, Option<u64>)>,
}
impl Dispatch {
    fn publish(&mut self, record: CachedRecord, source: Option<u64>) {
        self.serial += 1;
        if let Some(old) = self.latest.insert(record, self.serial) {
            self.ordered.remove(&old);
        }
        self.ordered.insert(self.serial, (record, source));
    }
    fn retain(&mut self, mut keep: impl FnMut(CachedRecord) -> bool) {
        self.latest.retain(|record, serial| {
            if keep(*record) {
                true
            } else {
                self.ordered.remove(serial);
                false
            }
        });
    }
}
struct State {
    dispatch: Dispatch,
    identity: Arc<SentryIdentity>,
    local_authority: Option<BlockSigningAuthority>,
    local_endpoints: Vec<BpEndpoint>,
    key: LocalPeeringKey,
    key_epoch: u32,
    rotate_at: u64,
    membership: Option<u64>,
    floors: BTreeMap<Name, u64>,
    sessions: BTreeMap<u64, Session>,
    keys: BTreeMap<Name, KeyEntry>,
    publications: BTreeMap<Name, Publication>,
    endpoint_leases: BTreeMap<Name, EndpointLease>,
    local_key: Option<SignedBpPeeringKey>,
    local_envelope: Option<WireEncryptedBpEnvelope>,
    dirty: bool,
    has_published: bool,
    refresh_at: u64,
    accepted: u64,
}
/// Owned by the session and shared by all generations of the immutable reader view.
/// A disconnect is terminal even if a keepalive is observed concurrently.
#[derive(Default)]
struct SessionActivity(AtomicU8);
impl SessionActivity {
    fn connected(&self) -> bool {
        self.0.load(Ordering::Acquire) != 2
    }
    fn healthy(&self) -> bool {
        self.0.load(Ordering::Acquire) == 1
    }
    fn set_healthy(&self, healthy: bool) {
        // Never resurrect a session that disconnected while its pong was processed.
        let _ = self.0.compare_exchange(
            u8::from(!healthy),
            u8::from(healthy),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
    fn disconnect(&self) {
        self.0.store(2, Ordering::Release);
    }
}
struct AdmittedSession {
    allow_stale: bool,
    fresh_proof: bool,
    credential: Credential,
    endpoint: Option<String>,
    activity: Arc<SessionActivity>,
}
struct PublishedEnvelope {
    seq: u64,
    membership_epoch: u64,
    expires_at: u64,
    credential: Credential,
    opened: Option<BpEndpointAnnouncement>,
}
/// The network reader, writer, reconciler and monitor each borrow an immutable view.
/// It contains no private keys, encrypted payloads, disk handles or worker locks.
struct Admission {
    identity: SentryPeeringCert,
    local_authority: Option<BlockSigningAuthority>,
    floors: BTreeMap<Name, u64>,
    sessions: BTreeMap<u64, AdmittedSession>,
    keys: BTreeMap<Name, KeyEntry>,
    publications: BTreeMap<Name, PublishedEnvelope>,
    endpoint_leases: BTreeMap<Name, EndpointLease>,
    local_key: Option<SignedBpPeeringKey>,
    local_seq: Option<u64>,
    accepted: u64,
}
impl Admission {
    fn capture(s: &State) -> Self {
        Self {
            identity: s.identity.cert().clone(),
            local_authority: s.local_authority.clone(),
            floors: s.floors.clone(),
            sessions: s
                .sessions
                .iter()
                .map(|(&id, p)| {
                    (
                        id,
                        AdmittedSession {
                            allow_stale: p.allow_stale,
                            fresh_proof: p.fresh_proof,
                            credential: p.credential.clone(),
                            endpoint: p.endpoint.clone(),
                            activity: p.activity.clone(),
                        },
                    )
                })
                .collect(),
            keys: s.keys.clone(),
            publications: s
                .publications
                .iter()
                .map(|(&name, p)| {
                    (
                        name,
                        PublishedEnvelope {
                            seq: p.packet.seq,
                            membership_epoch: p.packet.membership_epoch,
                            expires_at: p.packet.issued_at_ms.saturating_add(p.packet.ttl_ms),
                            credential: p.credential.clone(),
                            opened: p.opened.clone(),
                        },
                    )
                })
                .collect(),
            endpoint_leases: s.endpoint_leases.clone(),
            local_key: s.local_key.clone(),
            local_seq: s.local_envelope.as_ref().map(|e| e.seq),
            accepted: s.accepted,
        }
    }
    fn local_sync_valid(&self, m: &Membership, now: u64) -> bool {
        cert_current(&self.identity, &self.floors, now)
            && self
                .local_authority
                .as_ref()
                .is_some_and(|a| m.supports_for_sync(self.identity.producer, a))
    }
    fn local_valid(&self, m: &Membership, now: u64) -> bool {
        m.fresh_at(now) && self.local_sync_valid(m, now)
    }
    fn current(&self, id: u64, m: &Membership, now: u64) -> bool {
        self.local_sync_valid(m, now)
            && self.sessions.get(&id).is_some_and(|p| {
                (p.allow_stale || m.fresh_at(now))
                    && p.activity.connected()
                    && p.credential.sync_valid(m, &self.floors, now)
            })
    }
    fn private_current(&self, id: u64, m: &Membership, now: u64) -> bool {
        self.local_valid(m, now)
            && self.sessions.get(&id).is_some_and(|p| {
                p.fresh_proof && p.activity.connected() && p.credential.valid(m, &self.floors, now)
            })
    }
}
/// Mutations run on the publication thread or the bounded blocking pool. Publish at
/// scope exit (also on early returns) before releasing the writer lock.
struct Mutation<'a> {
    state: MutexGuard<'a, State>,
    admission: &'a watch::Sender<Arc<Admission>>,
}
impl Deref for Mutation<'_> {
    type Target = State;
    fn deref(&self) -> &State {
        &self.state
    }
}
impl DerefMut for Mutation<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}
impl Drop for Mutation<'_> {
    fn drop(&mut self) {
        self.admission
            .send_replace(Arc::new(Admission::capture(&self.state)));
    }
}
/// The single chain writer holds this while popping/replaying a candidate.
pub(crate) struct ForkTransition {
    service: Arc<Service>,
    released: bool,
}
impl ForkTransition {
    pub(crate) fn finish(mut self, publish: impl FnOnce()) {
        self.released = true;
        if self.service.fork_depth.fetch_sub(1, Ordering::AcqRel) == 1 {
            // The old view remains visibly suspended until publish installs the final result.
            publish();
        }
    }
}
impl Drop for ForkTransition {
    fn drop(&mut self) {
        if !self.released {
            self.service.fork_depth.fetch_sub(1, Ordering::AcqRel);
        }
        if self.service.fork_depth.load(Ordering::Acquire) == 0 {
            // An interrupted or unconfirmed branch must not leave a retained socket lease.
            self.service.membership.send_if_modified(|m| {
                if m.status.load(Ordering::Acquire) != FORKING {
                    return false;
                }
                m.status.store(0, Ordering::Release);
                *m = Arc::default();
                true
            });
        }
    }
}

pub(crate) struct Service {
    registry: Weak<crate::p2p_server::PeerRegistry>,
    pinned: BTreeSet<String>,
    chain: Checksum256,
    cfg: BpOptions,
    store: Mutex<Store>,
    state: Mutex<State>,
    admission: watch::Sender<Arc<Admission>>,
    membership: watch::Sender<Arc<Membership>>,
    fork_depth: AtomicUsize,
    input: mpsc::SyncSender<(u64, PrivatePacket)>,
}
impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BpPeering").finish_non_exhaustive()
    }
}
impl Service {
    pub(crate) fn start(
        cfg: BpOptions,
        chain: Checksum256,
        dir: &Path,
        pinned: &[String],
        registry: Weak<crate::p2p_server::PeerRegistry>,
    ) -> Result<Arc<Self>> {
        let identity = Arc::new(Self::load_identity(&cfg.peering)?);
        let local_endpoints = cfg.peering.local_endpoints()?;
        let mut store = Store::load(dir, chain)?;
        let now = now_ms();
        let key_epoch = store.new_key(now)?;
        let state = State {
            dispatch: Dispatch::default(),
            identity,
            local_authority: None,
            local_endpoints,
            key: LocalPeeringKey::generate()?,
            key_epoch,
            rotate_at: now.saturating_add(cfg.peering.key_rotation_secs * 1000),
            membership: None,
            floors: store.floors(),
            sessions: Default::default(),
            keys: Default::default(),
            publications: Default::default(),
            endpoint_leases: Default::default(),
            local_key: None,
            local_envelope: None,
            dirty: true,
            has_published: store.has_published(),
            refresh_at: 0,
            accepted: 0,
        };
        let (input, rx) = mpsc::sync_channel(128);
        let svc = Arc::new(Self {
            registry,
            pinned: pinned.iter().cloned().collect(),
            chain,
            cfg,
            store: Mutex::new(store),
            admission: watch::channel(Arc::new(Admission::capture(&state))).0,
            state: Mutex::new(state),
            membership: watch::channel(Arc::new(Membership::default())).0,
            fork_depth: 0.into(),
            input,
        });
        let weak = Arc::downgrade(&svc);
        std::thread::Builder::new()
            .name("bp-peering".into())
            .spawn(move || Self::work(weak, rx))?;
        Ok(svc)
    }
    fn mutate(&self) -> Mutation<'_> {
        Mutation {
            state: self.state.lock().unwrap(),
            admission: &self.admission,
        }
    }
    fn local_valid(s: &State, m: &Membership, now: u64) -> bool {
        let c = s.identity.cert();
        m.fresh_at(now)
            && cert_current(c, &s.floors, now)
            && s.local_authority
                .as_ref()
                .is_some_and(|a| m.supports_for_sync(c.producer, a))
    }
    fn verify_local(
        &self,
        s: &mut State,
        m: &Membership,
        now: u64,
        allow_stale: bool,
    ) -> Result<()> {
        ensure!(
            allow_stale || m.fresh_at(now),
            "fresh canonical BP authority unavailable"
        );
        let cert = s.identity.cert();
        ensure!(
            cert_current(cert, &s.floors, now),
            "local BP credential revoked or expired"
        );
        if s.local_authority
            .as_ref()
            .is_none_or(|a| !m.supports_for_sync(cert.producer, a))
        {
            let floor = s.floors.get(&cert.producer).copied().unwrap_or(0);
            s.local_authority = Some(verify_authority(m, cert.producer, allow_stale, |p| {
                cert.verify(&self.chain, p, now, floor)
            })?);
        }
        Ok(())
    }
    pub(super) fn begin_drain(
        &self,
        producer: Name,
        addr: &str,
    ) -> Option<crate::p2p_server::PeerQueue> {
        let s = self.admission.borrow().clone();
        let id = *s
            .sessions
            .iter()
            .find(|(_, p)| {
                p.activity.connected()
                    && p.credential.cert.producer == producer
                    && p.endpoint.as_deref() == Some(addr)
            })?
            .0;
        drop(s);
        self.registry.upgrade()?.begin_bp_drain(id)
    }
    fn load_identity(cfg: &super::PeeringConfig) -> Result<SentryIdentity> {
        SentryIdentity::load(
            cfg.sentry_cert_path
                .as_deref()
                .context("missing sentry certificate")?,
            cfg.sentry_peering_key_path
                .as_deref()
                .context("missing sentry key path")?,
        )
    }
    #[cfg(unix)]
    pub(crate) fn reload(&self, cfg: &super::PeeringConfig) -> Result<()> {
        let new = Arc::new(Self::load_identity(cfg)?);
        let endpoints = cfg.local_endpoints()?;
        let m = self.membership.borrow().clone();
        let mut s = self.mutate();
        ensure!(
            new.cert().producer == s.identity.cert().producer,
            "cannot change BP identity during reload"
        );
        let floor = s.floors.get(&new.cert().producer).copied().unwrap_or(0);
        m.verify(new.cert().producer, |p| {
            new.cert().verify(&self.chain, p, now_ms(), floor)
        })?;
        ensure!(
            new.cert().cert_seq >= s.identity.cert().cert_seq,
            "cannot roll back sentry certificate"
        );
        if new.cert() != s.identity.cert() {
            ensure!(
                new.cert().cert_seq > s.identity.cert().cert_seq,
                "replacement credential must advance its sequence"
            );
            s.rotate_at = 0;
            for p in s.sessions.values() {
                p.revoke();
            }
            s.sessions.clear();
        }
        self.note_floor(&mut s, new.cert())?;
        s.identity = new;
        s.local_authority = None;
        s.local_endpoints = endpoints;
        s.dirty = true;
        s.local_envelope = None;
        Ok(())
    }
    pub(crate) fn begin_canonical_fork(self: &Arc<Self>) -> ForkTransition {
        if self.fork_depth.fetch_add(1, Ordering::AcqRel) == 0 {
            self.membership
                .send_modify(|m| m.start_fork(Instant::now(), now_ms()));
        }
        ForkTransition {
            service: self.clone(),
            released: false,
        }
    }
    /// A committed extension may carry a new authority. Revoke its predecessor
    /// before disk bookkeeping; only publish its replacement after recording succeeds.
    pub(crate) fn suspend_if_authority_changed(
        &self,
        active: &ProducerAuthoritySchedule,
        pending: Option<&ProducerAuthoritySchedule>,
    ) {
        let changed = {
            let m = self.membership.borrow();
            m.recoverable() && (&m.active != active || m.pending.as_ref() != pending)
        };
        if changed {
            self.suspend_canonical_schedule();
        }
    }
    /// Revoke even readers that already hold the previous immutable schedule.
    pub(crate) fn suspend_canonical_schedule(&self) {
        self.membership.send_if_modified(|old| {
            if old.status.swap(0, Ordering::AcqRel) == 0 {
                return false;
            }
            *old = Arc::new(Membership::default());
            true
        });
    }
    pub(crate) fn set_canonical_schedule(
        &self,
        active: &ProducerAuthoritySchedule,
        pending: Option<&ProducerAuthoritySchedule>,
        head_time_ms: u64,
    ) {
        if self.fork_depth.load(Ordering::Acquire) > 0 {
            return;
        }
        // A proved but old tip can bootstrap signed-block sync. An implausibly
        // future timestamp cannot become fresh merely because wall time advances.
        let head_time_ms = if head_time_ms > now_ms().saturating_add(MAX_FUTURE_HEAD_MS) {
            0
        } else {
            head_time_ms
        };
        self.membership.send_if_modified(|old| {
            if &old.active == active && old.pending.as_ref() == pending && old.recoverable() {
                old.set_head(head_time_ms);
                return false;
            }
            old.status.store(0, Ordering::Release);
            let encoded = active.to_fc_bytes().and_then(|mut bytes| {
                if let Some(schedule) = pending {
                    bytes.extend(schedule.to_fc_bytes()?);
                }
                Ok(bytes)
            });
            let Ok(bytes) = encoded else {
                *old = Arc::new(Membership::default());
                return true;
            };
            let h = antelope_crypto::sha256(&bytes);
            let epoch = (u64::from(active.version) << 32)
                | u64::from(u32::from_le_bytes(h.0[..4].try_into().unwrap()));
            *old = Arc::new(Membership {
                canonical_head_ms: head_time_ms.into(),
                status: COMPLETED.into(),
                hold_until: OnceLock::new(),
                active: active.clone(),
                pending: pending.cloned(),
                epoch,
            });
            true
        });
    }
    fn note_floor(&self, s: &mut State, cert: &SentryPeeringCert) -> Result<()> {
        let floor = s.floors.get(&cert.producer).copied().unwrap_or(0);
        ensure!(cert.cert_seq >= floor, "sentry credential revoked");
        if cert.revoked_before_seq > floor {
            self.store
                .lock()
                .unwrap()
                .advance_floor(cert.producer, cert.revoked_before_seq)?;
            s.floors.insert(cert.producer, cert.revoked_before_seq);
            s.keys.remove(&cert.producer);
            s.publications.remove(&cert.producer);
            s.endpoint_leases.remove(&cert.producer);
            s.rotate_at = 0;
            s.dirty = true;
            s.local_envelope = None;
            s.sessions.retain(|_, p| {
                let keep = p.credential.cert.producer != cert.producer
                    || p.credential.cert.cert_seq >= cert.revoked_before_seq;
                if !keep {
                    p.revoke();
                }
                keep
            });
        }
        Ok(())
    }
    pub(crate) fn options(&self) -> &BpOptions {
        &self.cfg
    }
    fn denied(&self, n: Name) -> bool {
        self.cfg
            .peering
            .deny_producers
            .iter()
            .any(|v| v == &n.to_string())
    }
    fn work(weak: Weak<Self>, rx: mpsc::Receiver<(u64, PrivatePacket)>) {
        let mut tick = Instant::now();
        loop {
            let input = match rx.recv_timeout(Duration::from_millis(250)) {
                Ok(p) => Some(p),
                Err(mpsc::RecvTimeoutError::Timeout) => None,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let Some(s) = weak.upgrade() else { break };
            if let Some((id, packet)) = input {
                let _ = s.process(id, packet);
            }
            if Instant::now() >= tick {
                if let Err(e) = s.tick() {
                    tracing::debug!(error=%e,"BP publication deferred");
                }
                tick = Instant::now() + Duration::from_secs(1);
            }
            s.flush_pending();
        }
    }
    fn flush_pending(&self) {
        // Writers must see the admission snapshot for this batch before a frame is dequeued.
        // All production cache updates publish their snapshot before releasing this same lock.
        let m = self.membership.borrow().clone();
        let mut state = self.state.lock().unwrap();
        let now = now_ms();
        if !self.cfg.peering.enabled || !Self::local_valid(&state, &m, now) {
            return;
        }
        let local = state.identity.cert().producer;
        let State {
            dispatch,
            local_key,
            keys,
            local_envelope,
            publications,
            floors,
            sessions,
            ..
        } = &mut *state;
        dispatch.retain(|record| match record {
            CachedRecord::Key(n) if n == local => local_key.is_some(),
            CachedRecord::Envelope(n) if n == local => local_envelope.is_some(),
            CachedRecord::Key(n) => keys.contains_key(&n),
            CachedRecord::Envelope(n) => publications.contains_key(&n),
        });
        let mut batch = BTreeMap::new();
        for (&id, peer) in sessions.iter_mut() {
            if !peer.fresh_proof
                || !peer.activity.connected()
                || !peer.credential.valid(&m, floors, now)
            {
                continue;
            }
            peer.replay
                .start_if_ready(&mut peer.dispatch_cursor, dispatch, Instant::now());
            use std::ops::Bound::{Excluded, Unbounded};
            for (&serial, &(record, origin)) in dispatch
                .ordered
                .range((Excluded(peer.dispatch_cursor), Unbounded))
            {
                if origin == Some(id) || record.producer() == peer.credential.cert.producer {
                    peer.dispatch_cursor = serial;
                    continue;
                }
                // A full 16-frame queue pauses this peer only. The next pass resumes at the
                // same record; meanwhile, newly published versions coalesce in Dispatch.
                let Ok(slot) = peer.out.try_reserve() else {
                    break;
                };
                let packet = batch.entry(serial).or_insert_with(|| {
                    let packet = match record {
                        CachedRecord::Key(n) if n == local => {
                            PrivatePacket::Key(local_key.as_ref()?.clone())
                        }
                        CachedRecord::Envelope(n) if n == local => {
                            PrivatePacket::Envelope(local_envelope.as_ref()?.clone())
                        }
                        CachedRecord::Key(n) => {
                            let e = keys.get(&n)?;
                            if e.packet.ttl <= 1
                                || e.packet.expires_at_ms <= now
                                || !e.credential.valid(&m, floors, now)
                            {
                                return None;
                            }
                            let mut k = e.packet.clone();
                            k.ttl -= 1;
                            PrivatePacket::Key(k)
                        }
                        CachedRecord::Envelope(n) => {
                            let e = publications.get(&n)?;
                            if e.packet.ttl <= 1
                                || e.packet.membership_epoch != m.epoch
                                || e.packet.issued_at_ms.saturating_add(e.packet.ttl_ms) <= now
                                || !e.credential.valid(&m, floors, now)
                            {
                                return None;
                            }
                            let mut env = e.packet.clone();
                            env.ttl -= 1;
                            PrivatePacket::Envelope(env)
                        }
                    };
                    Some(Arc::new(packet))
                });
                if let Some(packet) = packet {
                    slot.send(Arc::clone(packet));
                }
                peer.dispatch_cursor = serial;
            }
        }
    }
    fn process(&self, id: u64, packet: PrivatePacket) -> Result<()> {
        let now = now_ms();
        let m = self.membership.borrow().clone();
        let mut s = self.mutate();
        ensure!(
            self.cfg.peering.enabled
                && Self::local_valid(&s, &m, now)
                && s.sessions.get(&id).is_some_and(|p| p.fresh_proof
                    && p.activity.connected()
                    && p.credential.valid(&m, &s.floors, now)),
            "BP session expired"
        );
        let (publisher, cert) = match &packet {
            PrivatePacket::Key(k) => (k.producer, k.auth.cert()),
            PrivatePacket::Envelope(e) => (e.publisher, e.auth.cert()),
        };
        // A still usable session certificate cannot publish into a newer issuer generation.
        // Reject the stale generation even when its body or old sequence is already cached.
        ensure!(
            cert.revoked_before_seq >= s.floors.get(&publisher).copied().unwrap_or(0),
            "stale BP publishing credential generation"
        );
        let authorize = |name, d: &Checksum256, a: &BpPeeringAuth| -> Result<()> {
            ensure!(!self.denied(name), "ineligible BP publisher");
            let floor = s.floors.get(&name).copied().unwrap_or(0);
            m.verify(name, |p| a.verify(name, d, &self.chain, p, now, floor))
                .map(|_| ())
        };
        match packet {
            PrivatePacket::Key(k) => {
                if let Some(cached) = s.keys.get(&k.producer)
                    && cached.packet.body == k.body
                    && cached.packet.auth == k.auth
                {
                    if cached.packet.expires_at_ms > now
                        && cached.credential.valid(&m, &s.floors, now)
                    {
                        let key = cached.key;
                        let serial = s.dispatch.serial;
                        if let Some(peer) = s.sessions.get_mut(&id) {
                            peer.observe_recipient_key(key, k.auth.cert(), serial);
                        }
                    }
                    return Ok(());
                }
                let key = k.verify(&self.chain, now, authorize)?;
                let cert = k.auth.cert();
                let floor = s.floors.get(&key.producer).copied().unwrap_or(0);
                let authority =
                    m.verify(key.producer, |p| cert.verify(&self.chain, p, now, floor))?;
                self.note_floor(&mut s, cert)?;
                if key.producer == s.identity.cert().producer {
                    return Ok(());
                }
                self.store.lock().unwrap().key(
                    key.producer,
                    cert.revoked_before_seq,
                    key.key_epoch,
                    key.peering_x25519_pk,
                )?;
                if let Some(old) = s.keys.get(&key.producer) {
                    ensure!(
                        k.key_epoch > old.key.key_epoch
                            || (key == old.key && k.issued_at_ms > old.packet.issued_at_ms),
                        "stale signed peering key"
                    );
                }
                let serial = s.dispatch.serial;
                if let Some(peer) = s.sessions.get_mut(&id) {
                    peer.observe_recipient_key(key, cert, serial);
                }
                s.keys.insert(
                    key.producer,
                    KeyEntry {
                        key,
                        credential: Credential {
                            cert: cert.clone(),
                            authority,
                        },
                        packet: k.clone(),
                    },
                );
                s.dirty = true;
                if k.ttl > 1 {
                    s.dispatch.publish(CachedRecord::Key(k.producer), Some(id));
                }
            }
            PrivatePacket::Envelope(mut env) => {
                let seen = s
                    .publications
                    .get(&env.publisher)
                    .is_some_and(|p| p.packet.seq >= env.seq);
                if seen
                    && env.auth.cert().revoked_before_seq
                        <= s.floors.get(&env.publisher).copied().unwrap_or(0)
                {
                    return Ok(());
                }
                let verified = env.verify(&self.chain, m.epoch, now, authorize)?;
                let names = m.names();
                ensure!(
                    env.recipients.iter().all(|w| names.contains(&w.recipient)),
                    "envelope recipient outside membership"
                );
                let opened = verified.open(s.identity.cert().producer, s.key_epoch, &s.key)?;
                let cert = env.auth.cert().clone();
                let floor = s.floors.get(&env.publisher).copied().unwrap_or(0);
                let authority =
                    m.verify(env.publisher, |p| cert.verify(&self.chain, p, now, floor))?;
                self.note_floor(&mut s, &cert)?;
                // An issuer-authorized generation change has retired the previous cached sequence.
                if s.publications
                    .get(&env.publisher)
                    .is_some_and(|p| p.packet.seq >= env.seq)
                    || env.publisher == s.identity.cert().producer
                {
                    return Ok(());
                }
                let ttl = env.ttl;
                env.ttl = 1;
                let digest = antelope_crypto::sha256(&env.to_fc_bytes()?);
                self.store.lock().unwrap().envelope(
                    env.publisher,
                    cert.revoked_before_seq,
                    env.seq,
                    digest,
                )?;
                env.ttl = ttl;
                if let Some(ann) = &opened {
                    if ann.endpoints.iter().any(|ep| ep.transport_flags & 1 != 0) {
                        s.endpoint_leases.insert(
                            env.publisher,
                            EndpointLease {
                                credential: Credential {
                                    cert: cert.clone(),
                                    authority: authority.clone(),
                                },
                                expires_at: ann.issued_at_ms.saturating_add(ann.ttl_ms),
                            },
                        );
                    } else {
                        s.endpoint_leases.remove(&env.publisher);
                    }
                }
                s.publications.insert(
                    env.publisher,
                    Publication {
                        credential: Credential {
                            cert: cert.clone(),
                            authority,
                        },
                        packet: env.clone(),
                        opened,
                    },
                );
                s.accepted += 1;
                if ttl > 1 {
                    s.dispatch
                        .publish(CachedRecord::Envelope(env.publisher), Some(id));
                }
            }
        }
        Ok(())
    }
    fn tick(&self) -> Result<()> {
        let now = now_ms();
        let m = self.membership.borrow().clone();
        let mut s = self.mutate();
        // Preserve only previously admitted credentials through a bounded handover.
        // Never run publication, renewal, or endpoint work on the retained view.
        if m.held_at(Instant::now(), now)
            && s.local_authority
                .as_ref()
                .is_some_and(|a| m.holds_credential(s.identity.cert(), a, &s.floors, now))
        {
            let State {
                sessions, floors, ..
            } = &mut *s;
            let current = self.membership.borrow();
            if !Arc::ptr_eq(&current, &m) {
                return Ok(());
            }
            sessions.retain(|_, peer| {
                let keep = peer.activity.connected()
                    && m.holds_credential(
                        &peer.credential.cert,
                        &peer.credential.authority,
                        floors,
                        now,
                    );
                if keep {
                    peer.dispatch_cursor = 0;
                } else {
                    peer.revoke();
                }
                keep
            });
            return Ok(());
        }
        if self.verify_local(&mut s, &m, now, true).is_err() {
            // Verification can straddle a completed switch. Revoke only against
            // the exact current view, under its short writer-publication fence.
            let current = self.membership.borrow();
            if !Arc::ptr_eq(&current, &m)
                || (m.held_at(Instant::now(), now)
                    && s.local_authority
                        .as_ref()
                        .is_some_and(|a| m.holds_credential(s.identity.cert(), a, &s.floors, now)))
            {
                return Ok(());
            }
            for (_, session) in std::mem::take(&mut s.sessions) {
                session.revoke();
            }
            s.local_authority = None;
            s.local_key = None;
            s.local_envelope = None;
            s.keys.clear();
            s.publications.clear();
            s.endpoint_leases.clear();
            s.dirty = true;
            return Ok(());
        }
        if !m.fresh_at(now) {
            // Only explicitly configured recovery links can outlive a stale local tip.
            // No stale certificate can publish, supply an endpoint or raise a journal floor.
            let current = self.membership.borrow();
            if !Arc::ptr_eq(&current, &m) || m.held_at(Instant::now(), now) {
                return Ok(());
            }
            let floors = s.floors.clone();
            s.sessions.retain(|_, p| {
                let keep = p.allow_stale
                    && p.activity.connected()
                    && p.credential.sync_valid(&m, &floors, now);
                if keep {
                    p.fresh_proof = false;
                    p.dispatch_cursor = 0;
                } else {
                    p.revoke();
                }
                keep
            });
            s.rotate_at = 0;
            s.dirty = true;
            return Ok(());
        }
        // Recheck the exact authority that authenticated each recovery session before allowing
        // endpoint traffic. Record higher issuer-signed floors only on the fresh canonical chain.
        let recovered: Vec<_> = s
            .sessions
            .iter()
            .filter(|(_, p)| {
                !p.fresh_proof && p.activity.connected() && p.credential.valid(&m, &s.floors, now)
            })
            .map(|(&id, p)| (id, p.credential.cert.clone()))
            .collect();
        for (id, cert) in recovered {
            if cert.cert_seq < s.floors.get(&cert.producer).copied().unwrap_or(0) {
                continue;
            }
            ensure!(
                m.fresh_at(now_ms()),
                "canonical BP authority changed during catch-up"
            );
            self.note_floor(&mut s, &cert)?;
            if let Some(p) = s.sessions.get_mut(&id) {
                p.fresh_proof = true;
            }
        }
        if s.membership != Some(m.epoch) {
            if s.membership.is_some() {
                s.rotate_at = 0;
            }
            s.membership = Some(m.epoch);
            s.dirty = true;
            s.publications.clear();
            s.local_envelope = None;
        }
        let floors = s.floors.clone();
        {
            let current = self.membership.borrow();
            if !Arc::ptr_eq(&current, &m) || !m.fresh_at(now_ms()) {
                return Ok(());
            }
            s.sessions.retain(|_, p| {
                let keep = p.activity.connected() && p.credential.valid(&m, &floors, now);
                if !keep {
                    p.revoke();
                }
                keep
            });
        }
        let local_cert = s.identity.cert().clone();
        self.note_floor(&mut s, &local_cert)?;
        if !self.cfg.peering.enabled {
            return Ok(());
        }
        let before = s.keys.len();
        s.keys
            .retain(|_, k| k.credential.valid(&m, &floors, now) && k.packet.expires_at_ms > now);
        if s.keys.len() != before {
            s.dirty = true;
        }
        s.endpoint_leases
            .retain(|_, lease| lease.valid(&m, &floors, now));
        s.publications.retain(|_, p| {
            p.packet.issued_at_ms.saturating_add(p.packet.ttl_ms) > now
                && p.credential.valid(&m, &floors, now)
        });
        if now >= s.rotate_at {
            let epoch = self.store.lock().unwrap().new_key(now)?;
            s.key = LocalPeeringKey::generate()?;
            s.key_epoch = epoch;
            s.rotate_at = now + self.cfg.peering.key_rotation_secs * 1000;
            s.local_key = None;
            s.local_envelope = None;
            s.dirty = true;
        }
        let cert = s.identity.cert();
        if cert.revoked_before_seq != s.floors.get(&cert.producer).copied().unwrap_or(0) {
            s.local_key = None;
            s.local_envelope = None;
            return Ok(());
        }
        if !s.dirty && now < s.refresh_at {
            return Ok(());
        }
        let identity = s.identity.clone();
        let cert = identity.cert();
        let floor = s.floors.get(&cert.producer).copied().unwrap_or(0);
        m.verify(cert.producer, |p| cert.verify(&self.chain, p, now, floor))?;
        self.note_floor(&mut s, cert)?;
        let expires = (now + self.cfg.peering.envelope_ttl_secs * 1000).min(cert.not_after_ms);
        ensure!(expires > now, "local BP credential expired");
        let publish_new_key = s.local_key.as_ref().is_none_or(|k| {
            k.key_epoch != s.key_epoch
                || now >= k.issued_at_ms + (k.expires_at_ms - k.issued_at_ms) / 2
                || k.auth.cert() != cert
        });
        if publish_new_key {
            let local = RecipientKey {
                producer: cert.producer,
                key_epoch: s.key_epoch,
                peering_x25519_pk: s.key.public_key(),
            };
            let packet = SignedBpPeeringKey::sign(&self.chain, 6, local, now, expires, |d| {
                identity.sign(d)
            })?;
            s.dispatch.publish(CachedRecord::Key(packet.producer), None);
            s.local_key = Some(packet);
        }
        let recipients: Vec<_> = s.keys.values().map(|k| k.key).collect();
        if !recipients.is_empty() && (!s.local_endpoints.is_empty() || s.has_published) {
            let seq = self.store.lock().unwrap().next_seq(now)?;
            let announcement = BpEndpointAnnouncement {
                version: 1,
                producer: cert.producer,
                seq,
                issued_at_ms: now,
                ttl_ms: expires - now,
                membership_epoch: m.epoch,
                drain_old_after_ms: (self.cfg.peering.drain_timeout_secs * 1000) as u32,
                endpoints: s.local_endpoints.clone(),
            };
            let env =
                WireEncryptedBpEnvelope::seal(&self.chain, 6, &announcement, &recipients, |d| {
                    identity.sign(d)
                })?;
            s.dispatch
                .publish(CachedRecord::Envelope(env.publisher), None);
            s.local_envelope = Some(env);
            s.has_published = true;
        }
        s.refresh_at = now + (expires - now) / 2;
        s.dirty = false;
        Ok(())
    }
    pub(super) fn fork_hold(&self) -> bool {
        self.membership.borrow().held_at(Instant::now(), now_ms())
    }
    pub(super) fn reconcile_view_if_ready(&self) -> Option<View> {
        let m = self.membership.borrow().clone();
        if m.held_at(Instant::now(), now_ms()) {
            return None;
        }
        let view = self.reconcile_for_membership(&m);
        (Arc::ptr_eq(&m, &self.membership.borrow()) && !m.held_at(Instant::now(), now_ms()))
            .then_some(view)
    }
    #[cfg(test)]
    fn reconcile_view(&self) -> View {
        self.reconcile_view_if_ready().unwrap_or_default()
    }
    fn reconcile_for_membership(&self, m: &Membership) -> View {
        let s = self.admission.borrow().clone();
        let now = now_ms();
        if !s.local_valid(m, now) {
            return View::default();
        }
        let mut active = m.names();
        active.remove(&s.identity.producer);
        active.retain(|n| !self.denied(*n));
        let announcements = s
            .publications
            .iter()
            .filter(|(_, p)| {
                p.membership_epoch == m.epoch
                    && p.credential.valid(m, &s.floors, now)
                    && p.expires_at > now
            })
            .filter_map(|(&n, p)| Some((n, p.opened.clone()?)))
            .collect();
        let healthy = s
            .sessions
            .values()
            .filter(|p| p.activity.healthy() && p.credential.valid(m, &s.floors, now))
            .filter_map(|p| Some((p.credential.cert.producer, p.endpoint.clone()?)))
            .collect();
        View {
            refresh_leases: s
                .endpoint_leases
                .iter()
                .filter(|(_, lease)| lease.valid(m, &s.floors, now))
                .map(|(&name, _)| name)
                .collect(),
            active,
            announcements,
            healthy,
        }
    }
    pub(crate) fn snapshot(&self) -> serde_json::Value {
        let m = self.membership.borrow().clone();
        let s = self.admission.borrow().clone();
        let now = now_ms();
        let sessions = s.sessions.iter().filter(|(id, _)| s.current(**id, &m, now));
        let sync_only = sessions
            .clone()
            .filter(|(id, _)| !s.private_current(**id, &m, now))
            .count();
        let sessions = sessions.map(|(_, session)| session);
        serde_json::json!({"enabled":true,"verified_sessions":sessions.clone().count(),"block_sync_only_sessions":sync_only,
            "dynamic_peers":sessions.clone().filter(|p|p.activity.healthy() && p.endpoint.as_ref().is_some_and(|e|!self.pinned.contains(e))).count(),
            "healthy_outbound":sessions.filter(|p|p.activity.healthy() && p.endpoint.is_some()).count(),
            "accepted_envelopes":s.accepted,"announcements":s.publications.values().filter(|p|p.opened.is_some()).count(),
            "encrypted_peering":self.cfg.peering.enabled,"authority_fresh":m.fresh_at(now),"membership_epoch":m.epoch,"known_recipient_keys":s.keys.len()})
    }
}
impl BpTransport for Service {
    fn outbound_policy(&self, _: &str) -> (Mode, Option<Name>) {
        (self.cfg.mode, None)
    }
    fn blocks_only(&self) -> bool {
        self.cfg.peering.blocks_only()
    }
    fn timeout(&self) -> Duration {
        Duration::from_secs(2)
    }
    fn prove(&self, t: &AuthTranscript, now: u64, allow_stale: bool) -> Result<AuthProof> {
        ensure!(t.chain_id == self.chain, "wrong BP authentication chain");
        let m = self.membership.borrow().clone();
        let mut s = self.mutate();
        self.verify_local(&mut s, &m, now, allow_stale)?;
        let proof = s.identity.prove(t, s.key_epoch, s.key.public_key(), now)?;
        ensure!(
            (allow_stale && m.recoverable()) || m.fresh_at(now_ms()),
            "canonical BP authority changed while signing"
        );
        Ok(proof)
    }
    fn verify(&self, t: &AuthTranscript, p: &AuthProof, now: u64, allow_stale: bool) -> Result<()> {
        ensure!(
            t.chain_id == self.chain && !self.denied(p.producer),
            "ineligible BP peer"
        );
        let m = self.membership.borrow().clone();
        let mut s = self.mutate();
        ensure!(
            p.producer != s.identity.cert().producer,
            "self peering credential"
        );
        let floor = s.floors.get(&p.producer).copied().unwrap_or(0);
        verify_authority(&m, p.producer, allow_stale, |sched| {
            p.verify(t, sched, now, floor)
        })?;
        RecipientKey {
            producer: p.producer,
            key_epoch: p.key_epoch,
            peering_x25519_pk: p.peering_x25519_pk,
        }
        .validate_public_key()?;
        if m.fresh_at(now_ms()) {
            self.note_floor(&mut s, p.auth.cert())?;
        }
        Ok(())
    }
    fn verified(
        &self,
        id: u64,
        proof: &AuthProof,
        out: async_queue::Sender<Arc<PrivatePacket>>,
        endpoint: Option<&str>,
        allow_stale: bool,
    ) -> Result<watch::Receiver<bool>> {
        let m = self.membership.borrow().clone();
        let now = now_ms();
        let mut s = self.mutate();
        self.verify_local(&mut s, &m, now, allow_stale)?;
        let cert = proof.auth.cert();
        let floor = s.floors.get(&proof.producer).copied().unwrap_or(0);
        let authority = verify_authority(&m, proof.producer, allow_stale, |p| {
            cert.verify(&self.chain, p, now, floor)
        })?;
        s.sessions.retain(|_, p| p.activity.connected());
        ensure!(
            s.sessions.len() < 256 && !s.sessions.contains_key(&id),
            "duplicate BP session or session capacity reached"
        );
        let fresh_proof = m.fresh_at(now_ms());
        ensure!(
            fresh_proof || (allow_stale && m.recoverable()),
            "BP authentication view changed"
        );
        if fresh_proof {
            self.note_floor(&mut s, cert)?;
        }
        if !fresh_proof && self.cfg.peering.enabled {
            // The peer may send its roster before this socket can accept it. Advertise a
            // new key on catch-up even if no stale worker tick occurred after admitting it.
            s.rotate_at = 0;
        }
        let (valid, rx) = watch::channel(true);
        s.sessions.insert(
            id,
            Session {
                allow_stale,
                fresh_proof,
                dispatch_cursor: 0,
                replay: CacheReplay::default(),
                observed_key: (
                    cert.revoked_before_seq,
                    proof.key_epoch,
                    proof.peering_x25519_pk,
                ),
                credential: Credential {
                    cert: cert.clone(),
                    authority,
                },
                out,
                valid,
                endpoint: endpoint.map(str::to_owned),
                activity: Arc::default(),
            },
        );
        Ok(rx)
    }
    fn current(&self, id: u64) -> bool {
        let m = self.membership.borrow().clone();
        let s = self.admission.borrow().clone();
        let now = now_ms();
        s.current(id, &m, now)
    }
    fn private_current(&self, id: u64) -> bool {
        let m = self.membership.borrow().clone();
        self.admission.borrow().private_current(id, &m, now_ms())
    }
    fn temporarily_suspended(&self, id: u64) -> bool {
        let m = self.membership.borrow().clone();
        let now = now_ms();
        if !m.held_at(Instant::now(), now) {
            return false;
        }
        let s = self.admission.borrow();
        s.local_authority
            .as_ref()
            .is_some_and(|a| m.holds_credential(&s.identity, a, &s.floors, now))
            && s.sessions.get(&id).is_some_and(|p| {
                p.activity.connected()
                    && m.holds_credential(
                        &p.credential.cert,
                        &p.credential.authority,
                        &s.floors,
                        now,
                    )
            })
    }
    fn permit_packet(&self, id: u64, packet: &PrivatePacket) -> bool {
        let m = self.membership.borrow().clone();
        let s = self.admission.borrow().clone();
        let now = now_ms();
        if !self.cfg.peering.enabled || !s.private_current(id, &m, now) {
            return false;
        }
        let cert = match packet {
            PrivatePacket::Key(k) => k.auth.cert(),
            PrivatePacket::Envelope(e) => e.auth.cert(),
        };
        if cert.revoked_before_seq != s.floors.get(&cert.producer).copied().unwrap_or(0) {
            return false;
        }
        match packet {
            PrivatePacket::Key(k) if k.producer == s.identity.producer => {
                s.local_key.as_ref().is_some_and(|local| {
                    local.body == k.body && k.auth.cert() == &s.identity && k.expires_at_ms > now
                })
            }
            PrivatePacket::Key(k) => s.keys.get(&k.producer).is_some_and(|e| {
                e.packet.body == k.body
                    && e.packet.auth == k.auth
                    && e.credential.valid(&m, &s.floors, now)
                    && k.expires_at_ms > now
            }),
            PrivatePacket::Envelope(e) => {
                if e.membership_epoch != m.epoch || e.issued_at_ms.saturating_add(e.ttl_ms) <= now {
                    return false;
                }
                if e.publisher == s.identity.producer {
                    s.local_seq == Some(e.seq) && e.auth.cert() == &s.identity
                } else {
                    s.publications.get(&e.publisher).is_some_and(|p| {
                        p.seq == e.seq
                            && p.credential.cert == *e.auth.cert()
                            && p.credential.valid(&m, &s.floors, now)
                    })
                }
            }
        }
    }
    fn received(&self, id: u64, p: PrivatePacket) {
        if self.cfg.peering.enabled && self.private_current(id) {
            let _ = self.input.try_send((id, p));
        }
    }
    fn set_healthy(&self, id: u64, healthy: bool) {
        let m = self.membership.borrow();
        let now = now_ms();
        // Hold attach/pong/miss health decisions on a single completed authority view.
        // A bounded switch itself is not evidence of a missed or recovered peer.
        if m.held_at(Instant::now(), now) {
            return;
        }
        let admission = self.admission.borrow();
        if let Some(p) = admission.sessions.get(&id) {
            p.activity
                .set_healthy(healthy && admission.private_current(id, &m, now));
        }
    }
    fn disconnected(&self, id: u64) {
        if let Some(p) = self.admission.borrow().sessions.get(&id) {
            p.activity.disconnect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::PrivateKey;
    use antelope_primitives::{BlockSigningAuthorityV0, KeyWeight, ProducerAuthority};
    use std::path::PathBuf;

    const CHAIN: Checksum256 = Checksum256([0x42; 32]);

    fn issuer(value: u8) -> PrivateKey {
        PrivateKey::from_k1_bytes([value; 32]).unwrap()
    }
    fn authority(name: Name, issuer: &PrivateKey) -> ProducerAuthority {
        ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: issuer.public_key(),
                    weight: 1,
                }],
            }),
        }
    }
    fn identity(
        dir: &Path,
        name: Name,
        issuer: &PrivateKey,
        seq: u64,
        floor: u64,
    ) -> (SentryIdentity, PathBuf, PathBuf) {
        let key = PrivateKey::from_k1_bytes([0x63; 32]).unwrap();
        let now = now_ms();
        let mut cert = SentryPeeringCert {
            version: 1,
            chain_id_prefix: [0x42; 8],
            producer: name,
            sentry_peering_pubkey: key.public_key(),
            not_before_ms: now - 1000,
            not_after_ms: now + 120_000,
            cert_seq: seq,
            revoked_before_seq: floor,
            issuer_kind: 0,
            signatures: vec![],
        };
        cert.signatures
            .push(issuer.sign_digest(&cert.digest(&CHAIN).unwrap()).unwrap());
        let cert_path = dir.join(format!("{}-{seq}.cert", name.0));
        let key_path = dir.join(format!("{}-{seq}.key", name.0));
        std::fs::write(&cert_path, cert.to_fc_bytes().unwrap()).unwrap();
        std::fs::write(&key_path, key.to_wif().unwrap()).unwrap();
        (
            SentryIdentity::load(&cert_path, &key_path).unwrap(),
            cert_path,
            key_path,
        )
    }
    fn transcript() -> AuthTranscript {
        AuthTranscript {
            signer_role: super::super::auth::AuthRole::Dialer,
            chain_id: CHAIN,
            signer_node_id: Checksum256([3; 32]),
            verifier_node_id: Checksum256([7; 32]),
            verifier_challenge_nonce: [8; 32],
            signer_challenge_nonce: [9; 32],
        }
    }
    fn opts(cert: PathBuf, key: PathBuf, exchange: bool) -> BpOptions {
        BpOptions {
            mode: Mode::Required,
            peering: super::super::PeeringConfig {
                enabled: exchange,
                sentry_cert_path: Some(cert),
                sentry_peering_key_path: Some(key),
                ..Default::default()
            },
            ..Default::default()
        }
    }
    #[test]
    fn admitted_network_callbacks_continue_while_worker_owns_state_and_journal() {
        let dir = tempfile::tempdir().unwrap();
        let (local, remote) = (issuer(0x11), issuer(0x24));
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (sentry, _, _) = identity(dir.path(), Name(2), &remote, 1, 0);
        let svc = Service::start(
            opts(cert, key, true),
            CHAIN,
            dir.path(),
            &["sentry.example.test:9876".to_owned()],
            Weak::new(),
        )
        .unwrap();
        let active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![authority(Name(1), &local), authority(Name(2), &remote)],
        };
        svc.set_canonical_schedule(&active, None, now_ms());
        let t = transcript();
        let proof = sentry
            .prove(
                &t,
                1,
                LocalPeeringKey::generate().unwrap().public_key(),
                now_ms(),
            )
            .unwrap();
        svc.verify(&t, &proof, now_ms(), false).unwrap();
        let (out, _packets) = async_queue::channel(16);
        let _valid = svc
            .verified(10, &proof, out, Some("sentry.example.test:9876"), false)
            .unwrap();
        svc.tick().unwrap();
        let packet = PrivatePacket::Key(svc.state.lock().unwrap().local_key.clone().unwrap());
        let (done, result) = mpsc::channel();
        let state = svc.state.lock().unwrap();
        let journal = svc.store.lock().unwrap();
        std::thread::scope(|threads| {
            threads.spawn(|| {
                svc.set_healthy(10, true);
                assert!(svc.current(10));
                assert!(svc.permit_packet(10, &packet));
                assert_eq!(svc.snapshot()["healthy_outbound"], 1);
                assert!(
                    svc.reconcile_view()
                        .healthy
                        .contains(&(Name(2), "sentry.example.test:9876".to_owned()))
                );
                assert_eq!(svc.snapshot()["dynamic_peers"], 0);
                svc.set_healthy(10, false);
                assert!(svc.reconcile_view().healthy.is_empty());
                svc.set_healthy(10, true);
                assert_eq!(svc.snapshot()["healthy_outbound"], 1);
                svc.disconnected(10);
                svc.set_healthy(10, true);
                assert!(!svc.current(10));
                assert!(svc.reconcile_view().healthy.is_empty());
                done.send(()).unwrap();
            });
            let callbacks_completed = result.recv_timeout(Duration::from_secs(2));
            drop(journal);
            drop(state);
            callbacks_completed.expect("network callbacks waited for the journal writer");
        });
    }

    /// The verifier tries every schedule the producer appears in and reports one summary
    /// error. A genuine proof made for another session must still be recognisable as
    /// misbehavior through that summary, or the listener never cools its host down. A
    /// proof outside the clock skew, and one from a producer in no schedule, must not be.
    #[test]
    fn a_proof_for_another_session_is_recognised_through_the_service_verifier() {
        use crate::bp_peering::transport::is_auth_misbehavior;
        let dir = tempfile::tempdir().unwrap();
        let (local, remote, absent) = (issuer(0x11), issuer(0x24), issuer(0x35));
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (sentry, _, _) = identity(dir.path(), Name(2), &remote, 1, 0);
        let (stranger, _, _) = identity(dir.path(), Name(3), &absent, 1, 0);
        let svc =
            Service::start(opts(cert, key, true), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![authority(Name(1), &local), authority(Name(2), &remote)],
        };
        svc.set_canonical_schedule(&active, None, now_ms());
        let now = now_ms();
        let x25519 = LocalPeeringKey::generate().unwrap().public_key();
        let t = transcript();
        let proof = sentry.prove(&t, 1, x25519, now).unwrap();
        svc.verify(&t, &proof, now, false).unwrap();

        let mut other_session = transcript();
        other_session.signer_challenge_nonce[0] ^= 1;
        let err = svc.verify(&other_session, &proof, now, false).unwrap_err();
        assert!(is_auth_misbehavior(&err), "{err:#}");

        let err = svc.verify(&t, &proof, now + 3_600_000, false).unwrap_err();
        assert!(!is_auth_misbehavior(&err), "{err:#}");

        let unlisted = stranger.prove(&t, 1, x25519, now).unwrap();
        let err = svc.verify(&t, &unlisted, now, false).unwrap_err();
        assert!(!is_auth_misbehavior(&err), "{err:#}");
    }

    #[test]
    fn local_recipient_policy_still_opens_authorized_publishers_multi_recipient_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let (local, remote, other) = (issuer(0x11), issuer(0x24), issuer(0x35));
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (sentry, _, _) = identity(dir.path(), Name(2), &remote, 1, 0);
        let mut options = opts(cert, key, true);
        options.peering.deny_producers.push(Name(3).to_string());
        let svc = Service::start(options, CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![
                authority(Name(1), &local),
                authority(Name(2), &remote),
                authority(Name(3), &other),
            ],
        };
        svc.set_canonical_schedule(&active, None, now_ms());
        let t = transcript();
        let proof = sentry
            .prove(
                &t,
                1,
                LocalPeeringKey::generate().unwrap().public_key(),
                now_ms(),
            )
            .unwrap();
        svc.verify(&t, &proof, now_ms(), false).unwrap();
        let (out, _packets) = async_queue::channel(16);
        let _valid = svc.verified(10, &proof, out, None, false).unwrap();
        svc.tick().unwrap();
        let ours = {
            let s = svc.state.lock().unwrap();
            RecipientKey {
                producer: Name(1),
                key_epoch: s.key_epoch,
                peering_x25519_pk: s.key.public_key(),
            }
        };
        let recipients = [
            ours,
            RecipientKey {
                producer: Name(3),
                key_epoch: 1,
                peering_x25519_pk: LocalPeeringKey::generate().unwrap().public_key(),
            },
        ];
        let announcement = BpEndpointAnnouncement {
            version: 1,
            producer: Name(2),
            seq: 1,
            issued_at_ms: now_ms(),
            ttl_ms: 10_000,
            membership_epoch: svc.membership.borrow().epoch,
            drain_old_after_ms: 1000,
            endpoints: vec![],
        };
        let packet = WireEncryptedBpEnvelope::seal(&CHAIN, 4, &announcement, &recipients, |d| {
            sentry.sign(d)
        })
        .unwrap();
        svc.process(10, PrivatePacket::Envelope(packet)).unwrap();
        let view = svc.reconcile_view();
        assert!(!view.active.contains(&Name(3)));
        assert_eq!(view.announcements.get(&Name(2)), Some(&announcement));
    }

    #[test]
    fn cache_replay_coalesces_rotations_without_interrupting_a_slow_scan() {
        let mut dispatch = Dispatch::default();
        for n in 1..=21 {
            dispatch.publish(CachedRecord::Key(Name(n)), None);
        }
        let now = Instant::now();
        let mut cursor = 16;
        let mut replay = CacheReplay::default();
        replay.request(21);
        dispatch.publish(CachedRecord::Envelope(Name(1)), None);
        replay.request(22);
        replay.start_if_ready(&mut cursor, &dispatch, now);
        assert_eq!(cursor, 16);
        cursor = 21;
        replay.start_if_ready(&mut cursor, &dispatch, now);
        assert_eq!(cursor, 0);
        cursor = 22;
        replay.request(22);
        replay.start_if_ready(&mut cursor, &dispatch, now + Duration::from_secs(29));
        assert_eq!(cursor, 22);
        replay.start_if_ready(&mut cursor, &dispatch, now + Duration::from_secs(30));
        assert_eq!(cursor, 0);
    }
    #[test]
    fn late_joiner_receives_a_full_roster_despite_a_slow_writer() {
        // The 21 publishers' 42 records exceed the real wire queue of 16 frames.
        let dir = tempfile::tempdir().unwrap();
        let issuer = issuer(0x28);
        let (_, cert, key) = identity(dir.path(), Name(1), &issuer, 1, 0);
        let svc =
            Service::start(opts(cert, key, true), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let roster: Vec<_> = (2..=22).map(Name).collect();
        let joiner = Name(23);
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: (1..=23).map(|i| authority(Name(i), &issuer)).collect(),
        };
        svc.set_canonical_schedule(&schedule, None, now_ms());
        svc.tick().unwrap();
        let now = now_ms();
        let epoch = svc.membership.borrow().epoch;
        let recipient = {
            let s = svc.state.lock().unwrap();
            RecipientKey {
                producer: Name(1),
                key_epoch: s.key_epoch,
                peering_x25519_pk: s.key.public_key(),
            }
        };
        let attach = |producer, id| {
            let (sentry, _, _) = identity(dir.path(), producer, &issuer, 1, 0);
            let t = transcript();
            let proof = sentry
                .prove(
                    &t,
                    1,
                    LocalPeeringKey::generate().unwrap().public_key(),
                    now,
                )
                .unwrap();
            svc.verify(&t, &proof, now, false).unwrap();
            let (out, rx) = async_queue::channel(16);
            svc.verified(id, &proof, out, None, false).unwrap();
            (rx, sentry)
        };
        let (mut source, _) = attach(roster[0], 10);
        let envelope = |signer: &SentryIdentity, seq| {
            let announcement = BpEndpointAnnouncement {
                version: 1,
                producer: signer.cert().producer,
                seq,
                issued_at_ms: now,
                ttl_ms: 60_000,
                membership_epoch: epoch,
                drain_old_after_ms: 1000,
                endpoints: vec![],
            };
            WireEncryptedBpEnvelope::seal(&CHAIN, 3, &announcement, &[recipient], |d| {
                signer.sign(d)
            })
            .unwrap()
        };
        for &name in &roster {
            let (sentry, _, _) = identity(dir.path(), name, &issuer, 1, 0);
            let key = RecipientKey {
                producer: name,
                key_epoch: 1,
                peering_x25519_pk: LocalPeeringKey::generate().unwrap().public_key(),
            };
            let packet =
                SignedBpPeeringKey::sign(&CHAIN, 3, key, now, now + 60000, |d| sentry.sign(d))
                    .unwrap();
            svc.process(10, PrivatePacket::Key(packet)).unwrap();
            svc.process(10, PrivatePacket::Envelope(envelope(&sentry, 1)))
                .unwrap();
        }
        let (mut destination, joiner_identity) = attach(joiner, 20);
        svc.flush_pending();
        assert_eq!(destination.len(), 16);
        let hot = *roster.last().unwrap();
        let (sentry, _, _) = identity(dir.path(), hot, &issuer, 1, 0);
        for seq in 2..=4 {
            svc.process(10, PrivatePacket::Envelope(envelope(&sentry, seq)))
                .unwrap();
            svc.flush_pending();
            assert_eq!(destination.len(), 16);
        }
        let mut keys = BTreeSet::new();
        let mut envelopes = BTreeMap::new();
        // Release one queue slot per pass to exercise resume after backpressure.
        while let Ok(packet) = destination.try_recv() {
            assert!(svc.permit_packet(20, &packet));
            match &*packet {
                PrivatePacket::Key(k) if k.producer != Name(1) => {
                    assert_eq!(k.ttl, 2);
                    assert!(keys.insert(k.producer));
                }
                PrivatePacket::Envelope(e) if e.publisher != Name(1) => {
                    assert_eq!(e.ttl, 2);
                    assert!(envelopes.insert(e.publisher, e.seq).is_none());
                }
                _ => {}
            }
            svc.flush_pending();
        }
        assert_eq!(keys, roster.iter().copied().collect());
        assert_eq!(envelopes.len(), roster.len());
        assert_eq!(envelopes[&hot], 4);
        while let Ok(packet) = source.try_recv() {
            match &*packet {
                PrivatePacket::Key(k) => assert_eq!(k.producer, Name(1)),
                PrivatePacket::Envelope(e) => assert_eq!(e.publisher, Name(1)),
            }
        }

        // The relay's copy alone must not request a replay. The first direct sighting of the
        // recovering peer's rotated key reoffers the entire cache through the same bounded queue.
        let key = RecipientKey {
            producer: joiner,
            key_epoch: 2,
            peering_x25519_pk: LocalPeeringKey::generate().unwrap().public_key(),
        };
        let signed = SignedBpPeeringKey::sign(&CHAIN, 3, key, now, now + 60_000, |d| {
            joiner_identity.sign(d)
        })
        .unwrap();
        svc.process(10, PrivatePacket::Key(signed.clone())).unwrap();
        svc.flush_pending();
        assert!(destination.try_recv().is_err());
        svc.process(20, PrivatePacket::Key(signed.clone())).unwrap();
        svc.flush_pending();
        let mut replayed_keys = BTreeSet::new();
        let mut replayed_envelopes = BTreeSet::new();
        while let Ok(packet) = destination.try_recv() {
            match &*packet {
                PrivatePacket::Key(k) if k.producer != Name(1) => {
                    assert_eq!(k.ttl, 2);
                    assert!(replayed_keys.insert(k.producer));
                }
                PrivatePacket::Envelope(e) if e.publisher != Name(1) => {
                    assert_eq!(e.ttl, 2);
                    assert!(replayed_envelopes.insert(e.publisher));
                }
                _ => {}
            }
            svc.flush_pending();
        }
        assert_eq!(replayed_keys, keys);
        assert_eq!(replayed_envelopes, keys);
        svc.process(20, PrivatePacket::Key(signed)).unwrap();
        let refresh = SignedBpPeeringKey::sign(&CHAIN, 3, key, now + 1, now + 60_001, |d| {
            joiner_identity.sign(d)
        })
        .unwrap();
        svc.process(20, PrivatePacket::Key(refresh)).unwrap();
        assert!(
            svc.state.lock().unwrap().sessions[&20]
                .replay
                .through
                .is_none()
        );
    }

    #[test]
    fn stale_seed_floors_take_effect_only_after_its_exact_issuer_is_current() {
        let dir = tempfile::tempdir().unwrap();
        let (local, remote, retired) = (issuer(0x11), issuer(0x24), issuer(0x35));
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (retired_sentry, _, _) = identity(dir.path(), Name(2), &retired, 40, 40);
        let (current_sentry, _, _) = identity(dir.path(), Name(3), &remote, 4, 4);
        let svc =
            Service::start(opts(cert, key, true), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let mut schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![
                authority(Name(1), &local),
                authority(Name(2), &retired),
                authority(Name(3), &remote),
            ],
        };
        let now = now_ms();
        svc.set_canonical_schedule(&schedule, None, now - MAX_CANONICAL_HEAD_AGE_MS - 1000);
        let t = transcript();
        assert!(svc.prove(&t, now, false).is_err());
        svc.prove(&t, now, true).unwrap();
        let key = LocalPeeringKey::generate().unwrap();
        let mut links = Vec::new();
        for (id, peer) in [(10, &retired_sentry), (11, &current_sentry)] {
            let proof = peer.prove(&t, 1, key.public_key(), now).unwrap();
            assert!(svc.verify(&t, &proof, now, false).is_err());
            svc.verify(&t, &proof, now, true).unwrap();
            let (out, _packets) = async_queue::channel(16);
            links.push(svc.verified(id, &proof, out, None, true).unwrap());
            assert!(svc.current(id));
            assert!(!svc.private_current(id));
            assert_eq!(svc.store.lock().unwrap().floor(proof.producer), 0);
        }
        svc.tick().unwrap();
        assert_eq!(svc.snapshot()["block_sync_only_sessions"], 2);
        schedule.producers[1] = authority(Name(2), &remote);
        schedule.version += 1;
        svc.set_canonical_schedule(&schedule, None, now_ms());
        svc.tick().unwrap();
        assert!(!svc.current(10));
        assert!(!*links[0].borrow());
        assert_eq!(svc.store.lock().unwrap().floor(Name(2)), 0);
        assert!(svc.private_current(11));
        assert!(*links[1].borrow());
        assert_eq!(svc.store.lock().unwrap().floor(Name(3)), 4);
        assert_eq!(svc.snapshot()["block_sync_only_sessions"], 0);
    }

    #[test]
    fn auth_only_accepts_a_pending_producer_and_revokes_an_existing_session() {
        let dir = tempfile::tempdir().unwrap();
        let local = issuer(0x11);
        let remote = issuer(0x24);
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (sentry, _, _) = identity(dir.path(), Name(2), &remote, 5, 0);
        let svc =
            Service::start(opts(cert, key, false), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![authority(Name(1), &local)],
        };
        let pending = ProducerAuthoritySchedule {
            version: 2,
            producers: vec![authority(Name(2), &remote)],
        };
        svc.set_canonical_schedule(&active, Some(&pending), now_ms());
        let t = transcript();
        let ephemeral = LocalPeeringKey::generate().unwrap();
        let now = now_ms();
        let proof = sentry.prove(&t, 1, ephemeral.public_key(), now).unwrap();
        svc.verify(&t, &proof, now, false).unwrap();
        let (out, mut packets) = async_queue::channel(8);
        let connected = svc.verified(10, &proof, out, None, false).unwrap();
        assert!(svc.current(10));
        svc.tick().unwrap();
        assert!(packets.try_recv().is_err());
        assert_eq!(svc.snapshot()["encrypted_peering"], false);
        let (new, _, _) = identity(dir.path(), Name(2), &remote, 6, 6);
        let replacement = new.prove(&t, 2, ephemeral.public_key(), now).unwrap();
        svc.verify(&t, &replacement, now, false).unwrap();
        assert!(!*connected.borrow());
        assert!(!svc.current(10));
        assert!(svc.verify(&t, &proof, now, false).is_err());
        assert_eq!(svc.store.lock().unwrap().floor(Name(2)), 6);
    }

    #[test]
    fn stale_startup_and_intermediate_fork_authorities_cannot_authorize_private_proofs() {
        let dir = tempfile::tempdir().unwrap();
        let producer = Name(1);
        let local = issuer(0x11);
        let (_, cert, key) = identity(dir.path(), producer, &local, 1, 0);
        let svc =
            Service::start(opts(cert, key, false), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![authority(producer, &local)],
        };
        let replacement = ProducerAuthoritySchedule {
            version: 2,
            producers: vec![authority(producer, &issuer(0x24))],
        };
        let now = now_ms();
        let t = transcript();
        assert!(svc.prove(&t, now, false).is_err());
        svc.set_canonical_schedule(&active, None, now - MAX_CANONICAL_HEAD_AGE_MS - 1);
        assert!(svc.prove(&t, now, false).is_err());
        let far_future = now + MAX_FUTURE_HEAD_MS + 10_000;
        svc.set_canonical_schedule(&active, None, far_future);
        assert!(!svc.membership.borrow().fresh_at(far_future));
        svc.set_canonical_schedule(&active, None, now);
        assert!(svc.prove(&t, now, false).is_ok());
        let old = svc.membership.borrow().clone();
        assert!(old.fresh_at(now + MAX_CANONICAL_HEAD_AGE_MS));
        assert!(!old.fresh_at(now + MAX_CANONICAL_HEAD_AGE_MS + 1));

        let transition = svc.begin_canonical_fork();
        assert!(!old.fresh_at(now));
        svc.set_canonical_schedule(&active, None, now);
        assert!(svc.prove(&t, now, false).is_err());
        drop(transition);
        assert!(svc.prove(&t, now, false).is_err());
        svc.set_canonical_schedule(&replacement, None, now);
        assert!(svc.prove(&t, now, false).is_err());
        // An independently restored canonical branch can authorize the same producer
        // again without reviving readers from before the transition.
        svc.suspend_if_authority_changed(&active, None);
        svc.set_canonical_schedule(&active, None, now_ms());
        assert!(svc.prove(&t, now, false).is_ok());
        assert!(!old.fresh_at(now));
    }

    #[test]
    fn bounded_nested_fork_holds_authenticated_sockets_across_tick_without_private_io() {
        let dir = tempfile::tempdir().unwrap();
        let local = issuer(0x11);
        let remote = issuer(0x24);
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (sentry, _, _) = identity(dir.path(), Name(2), &remote, 1, 0);
        let svc =
            Service::start(opts(cert, key, true), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let mut active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![authority(Name(1), &local), authority(Name(2), &remote)],
        };
        let now = now_ms();
        svc.set_canonical_schedule(&active, None, now);
        let t = transcript();
        let ephemeral = LocalPeeringKey::generate().unwrap();
        let proof = sentry.prove(&t, 1, ephemeral.public_key(), now).unwrap();
        svc.verify(&t, &proof, now, false).unwrap();
        let (out, _packets) = async_queue::channel(8);
        let alive = svc.verified(10, &proof, out, None, false).unwrap();
        svc.tick().unwrap();
        let packet = PrivatePacket::Key(svc.state.lock().unwrap().local_key.clone().unwrap());
        assert!(svc.permit_packet(10, &packet));
        let old = svc.membership.borrow().clone();
        let transition = svc.begin_canonical_fork();
        let nested = svc.begin_canonical_fork();
        let end = *old.hold_until.get().unwrap();
        assert!(!old.held_at(end, now));
        assert!(!old.held_at(
            end - Duration::from_millis(1),
            now + MAX_CANONICAL_HEAD_AGE_MS + 1
        ));
        assert!(svc.temporarily_suspended(10));
        assert!(!svc.temporarily_suspended(11));
        assert!(svc.reconcile_view_if_ready().is_none());
        assert!(svc.prove(&t, now, true).is_err());
        assert!(!svc.permit_packet(10, &packet));
        svc.tick().unwrap();
        assert!(*alive.borrow());
        nested.finish(|| panic!("nested replay published an intermediate schedule"));
        assert!(svc.temporarily_suspended(10));
        transition.finish(|| svc.set_canonical_schedule(&active, None, now_ms()));
        assert!(!svc.temporarily_suspended(10));
        assert!(svc.current(10));
        assert!(svc.permit_packet(10, &packet));
        let transition = svc.begin_canonical_fork();
        active.producers.pop();
        transition.finish(|| svc.set_canonical_schedule(&active, None, now_ms()));
        assert!(!svc.current(10));
        assert!(!svc.temporarily_suspended(10));
        svc.tick().unwrap();
        assert!(!*alive.borrow());
    }

    #[test]
    fn local_schedule_exit_stops_private_traffic_even_if_remote_authority_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let local = issuer(0x11);
        let remote = issuer(0x24);
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (sentry, _, _) = identity(dir.path(), Name(2), &remote, 5, 0);
        let svc =
            Service::start(opts(cert, key, true), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let mut active = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![authority(Name(1), &local), authority(Name(2), &remote)],
        };
        svc.set_canonical_schedule(&active, None, now_ms());
        let t = transcript();
        let now = now_ms();
        let pk = LocalPeeringKey::generate().unwrap().public_key();
        let proof = sentry.prove(&t, 1, pk, now).unwrap();
        svc.verify(&t, &proof, now, false).unwrap();
        let (out, _rx) = async_queue::channel(8);
        let connected = svc.verified(10, &proof, out, None, false).unwrap();
        svc.tick().unwrap();
        let k = svc.state.lock().unwrap().local_key.clone().unwrap();
        assert!(svc.permit_packet(10, &PrivatePacket::Key(k.clone())));
        active.producers.remove(0);
        svc.set_canonical_schedule(&active, None, now_ms());
        assert!(!svc.permit_packet(10, &PrivatePacket::Key(k)));
        assert!(!svc.current(10));
        svc.tick().unwrap();
        assert!(!*connected.borrow());
        assert!(svc.reconcile_view().active.is_empty());
    }
    #[test]
    fn issuer_generation_reopens_replay_and_key_refresh_preserves_an_authenticated_lease() {
        use super::super::envelope::{BpEndpointAddr, BpEndpointRole};
        let dir = tempfile::tempdir().unwrap();
        let local = issuer(0x11);
        let publisher = issuer(0x24);
        let relay = issuer(0x39);
        let (_, cert, key) = identity(dir.path(), Name(1), &local, 1, 0);
        let (old, _, _) = identity(dir.path(), Name(2), &publisher, 5, 0);
        let (new, _, _) = identity(dir.path(), Name(2), &publisher, 8, 8);
        let (courier, _, _) = identity(dir.path(), Name(3), &relay, 1, 0);
        let svc =
            Service::start(opts(cert, key, true), CHAIN, dir.path(), &[], Weak::new()).unwrap();
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![
                authority(Name(1), &local),
                authority(Name(2), &publisher),
                authority(Name(3), &relay),
            ],
        };
        svc.set_canonical_schedule(&schedule, None, now_ms());
        svc.tick().unwrap();
        let ephemeral = LocalPeeringKey::generate().unwrap();
        let now = now_ms();
        let proof = courier
            .prove(&transcript(), 1, ephemeral.public_key(), now)
            .unwrap();
        svc.verify(&transcript(), &proof, now, false).unwrap();
        let (out, _rx) = async_queue::channel(16);
        let _live = svc.verified(41, &proof, out, None, false).unwrap();
        let local_recipient = || {
            let s = svc.state.lock().unwrap();
            RecipientKey {
                producer: Name(1),
                key_epoch: s.key_epoch,
                peering_x25519_pk: s.key.public_key(),
            }
        };
        let epoch = svc.membership.borrow().epoch;
        let send_key = |signer: &SentryIdentity, key_epoch| {
            let key = RecipientKey {
                producer: Name(2),
                key_epoch,
                peering_x25519_pk: ephemeral.public_key(),
            };
            let key =
                SignedBpPeeringKey::sign(&CHAIN, 2, key, now, now + 60_000, |d| signer.sign(d))
                    .unwrap();
            svc.process(41, PrivatePacket::Key(key))
        };
        let send_announcement = |signer: &SentryIdentity, seq, recipient, withdraw| {
            let endpoints = if withdraw {
                vec![]
            } else {
                vec![BpEndpoint {
                    addr: BpEndpointAddr::Ipv4 {
                        ip: [127, 0, 0, 1],
                        port: 9876,
                    },
                    role: BpEndpointRole::Sentry,
                    priority: 0,
                    region_hint: [0; 8],
                    transport_flags: 1,
                }]
            };
            let ann = BpEndpointAnnouncement {
                version: 1,
                producer: Name(2),
                seq,
                issued_at_ms: now,
                ttl_ms: 60_000,
                membership_epoch: epoch,
                drain_old_after_ms: 0,
                endpoints,
            };
            let env =
                WireEncryptedBpEnvelope::seal(&CHAIN, 2, &ann, &[recipient], |d| signer.sign(d))
                    .unwrap();
            svc.process(41, PrivatePacket::Envelope(env))
        };
        send_key(&old, u32::MAX).unwrap();
        send_announcement(&old, u64::MAX, local_recipient(), false).unwrap();
        // A lower sequence in the first packet from the new issuer generation is accepted.
        send_announcement(&new, 1, local_recipient(), false).unwrap();
        send_key(&new, 1).unwrap();
        assert!(send_key(&old, u32::MAX).is_err());
        assert!(send_announcement(&old, u64::MAX, local_recipient(), false).is_err());
        assert_eq!(svc.reconcile_view().announcements[&Name(2)].seq, 1);

        // Model a real recipient-key rotation; the old wrap remains authenticated but cannot open.
        let prior = local_recipient();
        svc.mutate().rotate_at = 0;
        svc.tick().unwrap();
        assert_ne!(local_recipient().key_epoch, prior.key_epoch);
        send_announcement(&new, 2, prior, false).unwrap();
        let waiting = svc.reconcile_view();
        assert!(!waiting.announcements.contains_key(&Name(2)));
        assert!(waiting.refresh_leases.contains(&Name(2)));
        send_announcement(&new, 3, local_recipient(), false).unwrap();
        assert_eq!(svc.reconcile_view().announcements[&Name(2)].seq, 3);
        send_announcement(&new, 4, local_recipient(), true).unwrap();
        let withdrawn = svc.reconcile_view();
        assert!(withdrawn.announcements[&Name(2)].endpoints.is_empty());
        assert!(!withdrawn.refresh_leases.contains(&Name(2)));
    }
}

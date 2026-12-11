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
    path::Path,
    sync::{Arc, Mutex, Weak, mpsc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{mpsc as async_queue, watch};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
#[derive(Default)]
struct Membership {
    active: ProducerAuthoritySchedule,
    pending: Option<ProducerAuthoritySchedule>,
    epoch: u64,
}
impl Membership {
    fn schedules(&self) -> impl Iterator<Item = &ProducerAuthoritySchedule> {
        std::iter::once(&self.active).chain(self.pending.iter())
    }
    fn names(&self) -> BTreeSet<Name> {
        self.schedules()
            .flat_map(|s| s.producers.iter().map(|p| p.producer_name))
            .collect()
    }
    fn supports(&self, n: Name, authority: &BlockSigningAuthority) -> bool {
        self.schedules().any(|s| {
            s.producers
                .iter()
                .any(|p| p.producer_name == n && &p.authority == authority)
        })
    }
    fn verify(
        &self,
        name: Name,
        mut check: impl FnMut(&ProducerAuthoritySchedule) -> Result<()>,
    ) -> Result<BlockSigningAuthority> {
        for s in self.schedules() {
            if let Some(p) = s.producers.iter().find(|p| p.producer_name == name)
                && check(s).is_ok()
            {
                return Ok(p.authority.clone());
            }
        }
        anyhow::bail!("BP credential does not satisfy a current producer authority")
    }
}
struct Credential {
    cert: SentryPeeringCert,
    authority: BlockSigningAuthority,
}
impl Credential {
    fn valid(&self, m: &Membership, floors: &BTreeMap<Name, u64>, now: u64) -> bool {
        self.cert.not_before_ms <= now.saturating_add(30_000)
            && now <= self.cert.not_after_ms
            && self.cert.cert_seq >= floors.get(&self.cert.producer).copied().unwrap_or(0)
            && m.supports(self.cert.producer, &self.authority)
    }
}
struct Session {
    credential: Credential,
    out: async_queue::Sender<Arc<PrivatePacket>>,
    valid: watch::Sender<bool>,
    endpoint: Option<String>,
    healthy: bool,
}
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
struct State {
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
    local_key: Option<SignedBpPeeringKey>,
    local_envelope: Option<WireEncryptedBpEnvelope>,
    dirty: bool,
    has_published: bool,
    refresh_at: u64,
    accepted: u64,
}
pub(crate) struct Service {
    registry: Weak<crate::p2p_server::PeerRegistry>,
    pinned: BTreeSet<String>,
    chain: Checksum256,
    cfg: BpOptions,
    store: Mutex<Store>,
    state: Mutex<State>,
    membership: watch::Sender<Arc<Membership>>,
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
            state: Mutex::new(state),
            membership: watch::channel(Arc::new(Membership::default())).0,
            input,
        });
        let weak = Arc::downgrade(&svc);
        std::thread::Builder::new()
            .name("bp-peering".into())
            .spawn(move || Self::work(weak, rx))?;
        Ok(svc)
    }
    fn local_valid(s: &State, m: &Membership, now: u64) -> bool {
        let c = s.identity.cert();
        c.not_before_ms <= now.saturating_add(30_000)
            && now <= c.not_after_ms
            && c.cert_seq >= s.floors.get(&c.producer).copied().unwrap_or(0)
            && s.local_authority
                .as_ref()
                .is_some_and(|a| m.supports(c.producer, a))
    }
    fn verify_local(&self, s: &mut State, m: &Membership, now: u64) -> Result<()> {
        if !Self::local_valid(s, m, now) {
            let cert = s.identity.cert();
            let floor = s.floors.get(&cert.producer).copied().unwrap_or(0);
            let authority = m.verify(cert.producer, |p| cert.verify(&self.chain, p, now, floor))?;
            ensure!(now <= cert.not_after_ms, "local BP credential expired");
            s.local_authority = Some(authority);
        }
        Ok(())
    }
    pub(super) fn begin_drain(
        &self,
        producer: Name,
        addr: &str,
    ) -> Option<crate::p2p_server::PeerQueue> {
        let s = self.state.lock().unwrap();
        let id = *s
            .sessions
            .iter()
            .find(|(_, p)| {
                p.credential.cert.producer == producer && p.endpoint.as_deref() == Some(addr)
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
    pub(crate) fn reload(&self, cfg: &super::PeeringConfig) -> Result<()> {
        let new = Arc::new(Self::load_identity(cfg)?);
        let endpoints = cfg.local_endpoints()?;
        let m = self.membership.borrow().clone();
        let mut s = self.state.lock().unwrap();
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
                p.valid.send_replace(false);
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
    pub(crate) fn set_schedule(
        &self,
        active: &ProducerAuthoritySchedule,
        pending: Option<&ProducerAuthoritySchedule>,
    ) {
        self.membership.send_if_modified(|old| {
            if &old.active == active && old.pending.as_ref() == pending {
                return false;
            }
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
            s.rotate_at = 0;
            s.dirty = true;
            s.local_envelope = None;
            s.sessions.retain(|_, p| {
                let keep = p.credential.cert.producer != cert.producer
                    || p.credential.cert.cert_seq >= cert.revoked_before_seq;
                if !keep {
                    p.valid.send_replace(false);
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
        }
    }
    fn fanout(s: &State, m: &Membership, source: Option<u64>, packet: PrivatePacket, now: u64) {
        let packet = Arc::new(packet);
        for (&id, p) in &s.sessions {
            if source != Some(id) && p.credential.valid(m, &s.floors, now) {
                let _ = p.out.try_send(packet.clone());
            }
        }
    }
    fn process(&self, id: u64, packet: PrivatePacket) -> Result<()> {
        let now = now_ms();
        let m = self.membership.borrow().clone();
        let mut s = self.state.lock().unwrap();
        ensure!(
            self.cfg.peering.enabled
                && Self::local_valid(&s, &m, now)
                && s.sessions
                    .get(&id)
                    .is_some_and(|p| p.credential.valid(&m, &s.floors, now)),
            "BP session expired"
        );
        let authorize = |name, d: &Checksum256, a: &BpPeeringAuth| -> Result<()> {
            ensure!(!self.denied(name), "ineligible BP publisher");
            let floor = s.floors.get(&name).copied().unwrap_or(0);
            m.verify(name, |p| a.verify(name, d, &self.chain, p, now, floor))
                .map(|_| ())
        };
        match packet {
            PrivatePacket::Key(mut k) => {
                if s.keys
                    .get(&k.producer)
                    .is_some_and(|e| e.packet.body == k.body && e.packet.auth == k.auth)
                {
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
                    k.ttl -= 1;
                    Self::fanout(&s, &m, Some(id), PrivatePacket::Key(k), now);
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
                    env.recipients
                        .iter()
                        .all(|w| names.contains(&w.recipient) && !self.denied(w.recipient)),
                    "envelope recipient outside membership"
                );
                let opened = verified.open(s.identity.cert().producer, s.key_epoch, &s.key)?;
                let cert = env.auth.cert().clone();
                let floor = s.floors.get(&env.publisher).copied().unwrap_or(0);
                let authority =
                    m.verify(env.publisher, |p| cert.verify(&self.chain, p, now, floor))?;
                self.note_floor(&mut s, &cert)?;
                if seen || env.publisher == s.identity.cert().producer {
                    return Ok(());
                }
                let ttl = env.ttl;
                env.ttl = 1;
                let digest = antelope_crypto::sha256(&env.to_fc_bytes()?);
                self.store
                    .lock()
                    .unwrap()
                    .envelope(env.publisher, env.seq, digest)?;
                env.ttl = ttl;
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
                    env.ttl -= 1;
                    Self::fanout(&s, &m, Some(id), PrivatePacket::Envelope(env), now);
                }
            }
        }
        Ok(())
    }
    fn tick(&self) -> Result<()> {
        let now = now_ms();
        let m = self.membership.borrow().clone();
        let mut s = self.state.lock().unwrap();
        if self.verify_local(&mut s, &m, now).is_err() {
            for (_, session) in std::mem::take(&mut s.sessions) {
                session.valid.send_replace(false);
            }
            s.local_authority = None;
            s.local_key = None;
            s.local_envelope = None;
            s.keys.clear();
            s.publications.clear();
            s.dirty = true;
            return Ok(());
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
        s.sessions.retain(|_, p| {
            let keep = p.credential.valid(&m, &floors, now);
            if !keep {
                p.valid.send_replace(false);
            }
            keep
        });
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
            Self::fanout(&s, &m, None, PrivatePacket::Key(packet.clone()), now);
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
            Self::fanout(&s, &m, None, PrivatePacket::Envelope(env.clone()), now);
            s.local_envelope = Some(env);
            s.has_published = true;
        }
        s.refresh_at = now + (expires - now) / 2;
        s.dirty = false;
        Ok(())
    }
    pub(super) fn reconcile_view(&self) -> View {
        let m = self.membership.borrow().clone();
        let s = self.state.lock().unwrap();
        let now = now_ms();
        if !Self::local_valid(&s, &m, now) {
            return View {
                active: Default::default(),
                announcements: Default::default(),
                healthy: Default::default(),
            };
        }
        let mut active = m.names();
        active.remove(&s.identity.cert().producer);
        active.retain(|n| !self.denied(*n));
        let announcements = s
            .publications
            .iter()
            .filter(|(_, p)| {
                p.packet.membership_epoch == m.epoch
                    && p.credential.valid(&m, &s.floors, now)
                    && p.packet.issued_at_ms.saturating_add(p.packet.ttl_ms) > now
            })
            .filter_map(|(&n, p)| Some((n, p.opened.clone()?)))
            .collect();
        let healthy = s
            .sessions
            .values()
            .filter(|p| p.healthy && p.credential.valid(&m, &s.floors, now))
            .filter_map(|p| Some((p.credential.cert.producer, p.endpoint.clone()?)))
            .collect();
        View {
            active,
            announcements,
            healthy,
        }
    }
    pub(crate) fn snapshot(&self) -> serde_json::Value {
        let m = self.membership.borrow().clone();
        let s = self.state.lock().unwrap();
        let now = now_ms();
        let sessions = s
            .sessions
            .values()
            .filter(|p| p.credential.valid(&m, &s.floors, now));
        serde_json::json!({"enabled":true,"verified_sessions":sessions.clone().count(),
            "dynamic_peers":sessions.clone().filter(|p|p.healthy && p.endpoint.as_ref().is_some_and(|e|!self.pinned.contains(e))).count(),
            "healthy_outbound":sessions.filter(|p|p.healthy && p.endpoint.is_some()).count(),
            "accepted_envelopes":s.accepted,"announcements":s.publications.values().filter(|p|p.opened.is_some()).count(),
            "encrypted_peering":self.cfg.peering.enabled,"membership_epoch":m.epoch,"known_recipient_keys":s.keys.len()})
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
    fn prove(&self, t: &AuthTranscript, now: u64) -> Result<AuthProof> {
        ensure!(t.chain_id == self.chain, "wrong BP authentication chain");
        let m = self.membership.borrow().clone();
        let mut s = self.state.lock().unwrap();
        self.verify_local(&mut s, &m, now)?;
        s.identity.prove(t, s.key_epoch, s.key.public_key(), now)
    }
    fn verify(&self, t: &AuthTranscript, p: &AuthProof, now: u64) -> Result<()> {
        ensure!(
            t.chain_id == self.chain && !self.denied(p.producer),
            "ineligible BP peer"
        );
        let m = self.membership.borrow().clone();
        let mut s = self.state.lock().unwrap();
        ensure!(
            p.producer != s.identity.cert().producer,
            "self peering credential"
        );
        let floor = s.floors.get(&p.producer).copied().unwrap_or(0);
        m.verify(p.producer, |sched| p.verify(t, sched, now, floor))?;
        RecipientKey {
            producer: p.producer,
            key_epoch: p.key_epoch,
            peering_x25519_pk: p.peering_x25519_pk,
        }
        .validate_public_key()?;
        self.note_floor(&mut s, p.auth.cert())
    }
    fn verified(
        &self,
        id: u64,
        proof: &AuthProof,
        out: async_queue::Sender<Arc<PrivatePacket>>,
        endpoint: Option<&str>,
    ) -> Result<watch::Receiver<bool>> {
        let m = self.membership.borrow().clone();
        let now = now_ms();
        let mut s = self.state.lock().unwrap();
        self.verify_local(&mut s, &m, now)?;
        let cert = proof.auth.cert();
        let floor = s.floors.get(&proof.producer).copied().unwrap_or(0);
        let authority = m.verify(proof.producer, |p| cert.verify(&self.chain, p, now, floor))?;
        ensure!(
            s.sessions.len() < 256 && !s.sessions.contains_key(&id),
            "duplicate BP session or session capacity reached"
        );
        let (valid, rx) = watch::channel(true);
        if let Some(k) = &s.local_key
            && k.expires_at_ms > now
        {
            let _ = out.try_send(Arc::new(PrivatePacket::Key(k.clone())));
        }
        for e in s.keys.values().filter(|e| {
            e.packet.ttl > 1
                && e.packet.expires_at_ms > now
                && e.credential.valid(&m, &s.floors, now)
                && e.key.producer != proof.producer
        }) {
            let mut k = e.packet.clone();
            k.ttl -= 1;
            let _ = out.try_send(Arc::new(PrivatePacket::Key(k)));
        }
        if let Some(env) = &s.local_envelope
            && env.membership_epoch == m.epoch
            && env.issued_at_ms + env.ttl_ms > now
        {
            let _ = out.try_send(Arc::new(PrivatePacket::Envelope(env.clone())));
        }
        for p in s.publications.values().filter(|p| {
            p.packet.publisher != proof.producer
                && p.packet.ttl > 1
                && p.packet.membership_epoch == m.epoch
                && p.packet.issued_at_ms + p.packet.ttl_ms > now
                && p.credential.valid(&m, &s.floors, now)
        }) {
            let mut e = p.packet.clone();
            e.ttl -= 1;
            let _ = out.try_send(Arc::new(PrivatePacket::Envelope(e)));
        }
        s.sessions.insert(
            id,
            Session {
                credential: Credential {
                    cert: cert.clone(),
                    authority,
                },
                out,
                valid,
                endpoint: endpoint.map(str::to_owned),
                healthy: false,
            },
        );
        Ok(rx)
    }
    fn current(&self, id: u64) -> bool {
        let m = self.membership.borrow().clone();
        let s = self.state.lock().unwrap();
        let now = now_ms();
        Self::local_valid(&s, &m, now)
            && s.sessions
                .get(&id)
                .is_some_and(|p| p.credential.valid(&m, &s.floors, now))
    }
    fn permit_packet(&self, id: u64, packet: &PrivatePacket) -> bool {
        let m = self.membership.borrow().clone();
        let s = self.state.lock().unwrap();
        let now = now_ms();
        if !self.cfg.peering.enabled
            || !Self::local_valid(&s, &m, now)
            || !s
                .sessions
                .get(&id)
                .is_some_and(|p| p.credential.valid(&m, &s.floors, now))
        {
            return false;
        }
        match packet {
            PrivatePacket::Key(k) if k.producer == s.identity.cert().producer => {
                s.local_key.as_ref().is_some_and(|local| {
                    local.body == k.body
                        && k.auth.cert() == s.identity.cert()
                        && k.expires_at_ms > now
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
                if e.publisher == s.identity.cert().producer {
                    s.local_envelope
                        .as_ref()
                        .is_some_and(|v| v.seq == e.seq && e.auth.cert() == s.identity.cert())
                } else {
                    s.publications.get(&e.publisher).is_some_and(|p| {
                        p.packet.seq == e.seq && p.credential.valid(&m, &s.floors, now)
                    })
                }
            }
        }
    }
    fn received(&self, id: u64, p: PrivatePacket) {
        if self.cfg.peering.enabled {
            let _ = self.input.try_send((id, p));
        }
    }
    fn healthy(&self, id: u64) {
        if let Some(p) = self.state.lock().unwrap().sessions.get_mut(&id) {
            p.healthy = true;
        }
    }
    fn disconnected(&self, id: u64) {
        self.state.lock().unwrap().sessions.remove(&id);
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
        svc.set_schedule(&active, Some(&pending));
        let t = transcript();
        let ephemeral = LocalPeeringKey::generate().unwrap();
        let now = now_ms();
        let proof = sentry.prove(&t, 1, ephemeral.public_key(), now).unwrap();
        svc.verify(&t, &proof, now).unwrap();
        let (out, mut packets) = async_queue::channel(8);
        let connected = svc.verified(10, &proof, out, None).unwrap();
        assert!(svc.current(10));
        svc.tick().unwrap();
        assert!(packets.try_recv().is_err());
        assert_eq!(svc.snapshot()["encrypted_peering"], false);
        let (new, _, _) = identity(dir.path(), Name(2), &remote, 6, 6);
        let replacement = new.prove(&t, 2, ephemeral.public_key(), now).unwrap();
        svc.verify(&t, &replacement, now).unwrap();
        assert!(!*connected.borrow());
        assert!(!svc.current(10));
        assert!(svc.verify(&t, &proof, now).is_err());
        assert_eq!(svc.store.lock().unwrap().floor(Name(2)), 6);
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
        svc.set_schedule(&active, None);
        let t = transcript();
        let now = now_ms();
        let pk = LocalPeeringKey::generate().unwrap().public_key();
        let proof = sentry.prove(&t, 1, pk, now).unwrap();
        svc.verify(&t, &proof, now).unwrap();
        let (out, _rx) = async_queue::channel(8);
        let connected = svc.verified(10, &proof, out, None).unwrap();
        svc.tick().unwrap();
        let k = svc.state.lock().unwrap().local_key.clone().unwrap();
        assert!(svc.permit_packet(10, &PrivatePacket::Key(k.clone())));
        active.producers.remove(0);
        svc.set_schedule(&active, None);
        assert!(!svc.permit_packet(10, &PrivatePacket::Key(k)));
        assert!(!svc.current(10));
        svc.tick().unwrap();
        assert!(!*connected.borrow());
        assert!(svc.reconcile_view().active.is_empty());
    }
}

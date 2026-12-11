//! Signed peering keys and recipient-encrypted endpoint announcements (variant 16).
use std::ops::Deref;

use antelope_primitives::{Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, Name};
use anyhow::{Result, anyhow, ensure};
use ring::{aead, hkdf};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use super::auth::BpPeeringAuth;

pub const MAX_BP_ENDPOINTS_PER_ANNOUNCEMENT: usize = 8;
pub const MAX_ENVELOPE_RECIPIENTS: usize = 64;
pub const MAX_LIFETIME_MS: u64 = 7 * 24 * 60 * 60 * 1000;
// 46 fixed bytes plus at most eight maximum-size DNS endpoint records and an AEAD tag.
const MAX_CIPHERTEXT: usize = 2304;
const KEY_DOMAIN: &[u8] = b"antelope-bp-peering-key-v1\0";
const ENVELOPE_DOMAIN: &[u8] = b"antelope-bp-envelope-v1\0";

fn invalid(reason: &'static str) -> CodecError {
    CodecError::InvalidValue { reason }
}

// Signed senders and receivers can differ slightly in wall time. An exclusive
// expiry still applies exactly as signed; only the not-yet-issued edge has slack.
fn current_lifetime(issued: u64, expires: u64, now: u64) -> bool {
    const MAX_FUTURE_ISSUE_MS: u64 = 5_000;
    issued <= now.saturating_add(MAX_FUTURE_ISSUE_MS) && now < expires
}

fn lifetime(start: u64, duration: u64) -> Result<u64, CodecError> {
    if !(1..=MAX_LIFETIME_MS).contains(&duration) {
        return Err(invalid("invalid BP record lifetime"));
    }
    start
        .checked_add(duration)
        .ok_or(invalid("overflowing BP record lifetime"))
}

fn relay_ttl(ttl: u8) -> Result<(), CodecError> {
    if !(1..=8).contains(&ttl) {
        return Err(invalid("invalid BP relay TTL"));
    }
    Ok(())
}

// Every variable-size field here fits within two varuint bytes. Unlike the general Spring
// reader, reject alternative encodings of the same length in signed protocol records.
fn bounded_len(r: &mut FcReader<'_>, max: usize) -> Result<usize, CodecError> {
    let start = r.position();
    let n = r.read_varuint32()? as usize;
    if n > max || r.position() - start != if n < 128 { 1 } else { 2 } {
        return Err(invalid("noncanonical or excessive BP record length"));
    }
    Ok(n)
}

fn read_records<T: FcDecode>(r: &mut FcReader<'_>, max: usize) -> Result<Vec<T>, CodecError> {
    let n = bounded_len(r, max)?;
    (0..n).map(|_| T::fc_decode(r)).collect()
}

fn hash(parts: &[&[u8]]) -> Checksum256 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    Checksum256(h.finalize().into())
}

// Declare fixed field order once for encoding and decoding.
macro_rules! record {
    ($ty:ty, $($field:ident),+ $(,)?) => {
        impl FcEncode for $ty {
            fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
                $(self.$field.fc_encode(w)?;)+
                Ok(())
            }
        }
        impl FcDecode for $ty {
            fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
                Ok(Self { $($field: FcDecode::fc_decode(r)?),+ })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum BpEndpointRole {
    Producer,
    Sentry,
    Finalizer,
    BackupSentry,
}

impl FcEncode for BpEndpointRole {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        (*self as u8).fc_encode(w)
    }
}
impl FcDecode for BpEndpointRole {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        match r.read_u8()? {
            0 => Ok(Self::Producer),
            1 => Ok(Self::Sentry),
            2 => Ok(Self::Finalizer),
            3 => Ok(Self::BackupSentry),
            _ => Err(invalid("unknown BP endpoint role")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpEndpointAddr {
    Ipv4 { ip: [u8; 4], port: u16 },
    Ipv6 { ip: [u8; 16], port: u16 },
    DnsName { host: String, port: u16 },
}
impl BpEndpointAddr {
    pub fn validate(&self) -> Result<(), CodecError> {
        let port = match self {
            Self::Ipv4 { port, .. } | Self::Ipv6 { port, .. } => port,
            Self::DnsName { host, port } => {
                if host.len() > 253
                    || !host.split('.').all(|s| {
                        (1..=63).contains(&s.len())
                            && !s.starts_with('-')
                            && !s.ends_with('-')
                            && s.bytes()
                                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                    })
                {
                    return Err(invalid("invalid BP endpoint DNS hostname"));
                }
                port
            }
        };
        if *port == 0 {
            return Err(invalid("zero BP endpoint port"));
        }
        Ok(())
    }
}

impl FcEncode for BpEndpointAddr {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.validate()?;
        match self {
            Self::Ipv4 { ip, port } => {
                w.write_u8(0);
                w.write_raw(ip);
                w.write_u16(*port);
            }
            Self::Ipv6 { ip, port } => {
                w.write_u8(1);
                w.write_raw(ip);
                w.write_u16(*port);
            }
            Self::DnsName { host, port } => {
                w.write_u8(2);
                w.write_str(host)?;
                w.write_u16(*port);
            }
        }
        Ok(())
    }
}
impl FcDecode for BpEndpointAddr {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let addr = match r.read_u8()? {
            0 => Self::Ipv4 {
                ip: r.read_exact_array()?,
                port: u16::fc_decode(r)?,
            },
            1 => Self::Ipv6 {
                ip: r.read_exact_array()?,
                port: u16::fc_decode(r)?,
            },
            2 => {
                let n = bounded_len(r, 253)?;
                Self::DnsName {
                    host: std::str::from_utf8(r.read_exact(n)?)?.to_owned(),
                    port: u16::fc_decode(r)?,
                }
            }
            _ => return Err(invalid("unknown BP endpoint address type")),
        };
        addr.validate()?;
        Ok(addr)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpEndpoint {
    pub addr: BpEndpointAddr,
    pub role: BpEndpointRole,
    pub priority: u8,
    pub region_hint: [u8; 8],
    pub transport_flags: u8,
}
record!(
    BpEndpoint,
    addr,
    role,
    priority,
    region_hint,
    transport_flags
);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpEndpointAnnouncement {
    pub version: u8,
    pub producer: Name,
    pub seq: u64,
    pub issued_at_ms: u64,
    pub ttl_ms: u64,
    pub membership_epoch: u64,
    pub drain_old_after_ms: u32,
    pub endpoints: Vec<BpEndpoint>,
}
impl BpEndpointAnnouncement {
    pub fn validate(&self) -> Result<(), CodecError> {
        lifetime(self.issued_at_ms, self.ttl_ms)?;
        if self.version != 1
            || self.producer == Name(0)
            || self.endpoints.len() > MAX_BP_ENDPOINTS_PER_ANNOUNCEMENT
        {
            return Err(invalid("invalid BP endpoint announcement"));
        }
        for (i, e) in self.endpoints.iter().enumerate() {
            e.addr.validate()?;
            let region_end = e
                .region_hint
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(e.region_hint.len());
            if e.transport_flags & !7 != 0
                || !e.region_hint[..region_end].iter().all(u8::is_ascii_graphic)
                || e.region_hint[region_end..].iter().any(|&b| b != 0)
                || self.endpoints[..i].iter().any(|x| x.addr == e.addr)
            {
                return Err(invalid("invalid BP endpoint metadata or duplicate address"));
            }
        }
        if !self.endpoints.is_sorted_by_key(|e| (e.priority, e.role)) {
            return Err(invalid("BP endpoints are out of priority order"));
        }
        Ok(())
    }
}
impl FcEncode for BpEndpointAnnouncement {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.validate()?;
        w.write_u8(self.version);
        self.producer.fc_encode(w)?;
        w.write_u64(self.seq);
        w.write_u64(self.issued_at_ms);
        w.write_u64(self.ttl_ms);
        w.write_u64(self.membership_epoch);
        w.write_u32(self.drain_old_after_ms);
        self.endpoints.fc_encode(w)
    }
}
impl FcDecode for BpEndpointAnnouncement {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let a = Self {
            version: r.read_u8()?,
            producer: Name::fc_decode(r)?,
            seq: u64::fc_decode(r)?,
            issued_at_ms: u64::fc_decode(r)?,
            ttl_ms: u64::fc_decode(r)?,
            membership_epoch: u64::fc_decode(r)?,
            drain_old_after_ms: u32::fc_decode(r)?,
            endpoints: read_records(r, MAX_BP_ENDPOINTS_PER_ANNOUNCEMENT)?,
        };
        a.validate()?;
        Ok(a)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecipientKey {
    pub producer: Name,
    pub key_epoch: u32,
    pub peering_x25519_pk: [u8; 32],
}
record!(RecipientKey, producer, key_epoch, peering_x25519_pk);

impl RecipientKey {
    /// Every clamped X25519 scalar yields zero on non-contributory inputs.
    /// A public test scalar lets the cache screen a verified key before publication.
    pub fn validate_public_key(&self) -> Result<()> {
        let probe = StaticSecret::from([0x42; 32]);
        ensure!(
            self.producer != Name(0)
                && probe
                    .diffie_hellman(&PublicKey::from(self.peering_x25519_pk))
                    .was_contributory(),
            "invalid BP recipient key"
        );
        Ok(())
    }
}

/// X25519 recipient key. The underlying secret and DH result are zeroized on drop.
pub struct LocalPeeringKey(StaticSecret);
impl LocalPeeringKey {
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut seed[..]).map_err(|_| anyhow!("BP key entropy unavailable"))?;
        Ok(Self(StaticSecret::from(*seed)))
    }
    pub fn public_key(&self) -> [u8; 32] {
        PublicKey::from(&self.0).to_bytes()
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeeringKeyBody {
    pub version: u8,
    pub chain_id_prefix: [u8; 8],
    pub producer: Name,
    pub key_epoch: u32,
    pub peering_x25519_pk: [u8; 32],
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}
record!(
    PeeringKeyBody,
    version,
    chain_id_prefix,
    producer,
    key_epoch,
    peering_x25519_pk,
    issued_at_ms,
    expires_at_ms
);

impl PeeringKeyBody {
    fn validate(&self) -> Result<(), CodecError> {
        if self.version != 1 || self.producer == Name(0) || self.peering_x25519_pk == [0; 32] {
            return Err(invalid("invalid signed BP key"));
        }
        lifetime(
            self.issued_at_ms,
            self.expires_at_ms.saturating_sub(self.issued_at_ms),
        )?;
        Ok(())
    }
    fn digest(&self, chain: &Checksum256) -> Result<Checksum256> {
        Ok(hash(&[KEY_DOMAIN, &chain.0, &self.to_fc_bytes()?]))
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBpPeeringKey {
    pub ttl: u8,
    pub body: PeeringKeyBody,
    pub auth: BpPeeringAuth,
}
impl Deref for SignedBpPeeringKey {
    type Target = PeeringKeyBody;
    fn deref(&self) -> &Self::Target {
        &self.body
    }
}
impl SignedBpPeeringKey {
    pub fn sign(
        chain: &Checksum256,
        ttl: u8,
        key: RecipientKey,
        issued_at_ms: u64,
        expires_at_ms: u64,
        sign: impl FnOnce(&Checksum256) -> Result<BpPeeringAuth>,
    ) -> Result<Self> {
        relay_ttl(ttl)?;
        key.validate_public_key()?;
        let body = PeeringKeyBody {
            version: 1,
            chain_id_prefix: chain.0[..8].try_into().unwrap(),
            producer: key.producer,
            key_epoch: key.key_epoch,
            peering_x25519_pk: key.peering_x25519_pk,
            issued_at_ms,
            expires_at_ms,
        };
        body.validate()?;
        let auth = sign(&body.digest(chain)?)?;
        Ok(Self { ttl, body, auth })
    }
    pub fn verify(
        &self,
        chain: &Checksum256,
        now_ms: u64,
        verify: impl FnOnce(Name, &Checksum256, &BpPeeringAuth) -> Result<()>,
    ) -> Result<RecipientKey> {
        self.body.validate()?;
        relay_ttl(self.ttl)?;
        ensure!(
            self.chain_id_prefix == chain.0[..8]
                && current_lifetime(self.issued_at_ms, self.expires_at_ms, now_ms),
            "BP key outside current chain or time window"
        );
        verify(self.producer, &self.body.digest(chain)?, &self.auth)?;
        let key = RecipientKey {
            producer: self.producer,
            key_epoch: self.key_epoch,
            peering_x25519_pk: self.peering_x25519_pk,
        };
        key.validate_public_key()?;
        Ok(key)
    }
}
impl FcEncode for SignedBpPeeringKey {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        relay_ttl(self.ttl)?;
        self.body.validate()?;
        w.write_u8(self.ttl);
        self.body.fc_encode(w)?;
        self.auth.fc_encode(w)
    }
}
impl FcDecode for SignedBpPeeringKey {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let ttl = r.read_u8()?;
        relay_ttl(ttl)?;
        let body = PeeringKeyBody::fc_decode(r)?;
        body.validate()?;
        Ok(Self {
            ttl,
            body,
            auth: BpPeeringAuth::fc_decode(r)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrappedEpochKey {
    pub recipient: Name,
    pub recipient_key_epoch: u32,
    pub wrapped_dek: [u8; 48],
}
record!(WrappedEpochKey, recipient, recipient_key_epoch, wrapped_dek);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub version: u8,
    pub cipher_suite: u8,
    pub chain_id_prefix: [u8; 8],
    pub publisher: Name,
    pub seq: u64,
    pub issued_at_ms: u64,
    pub ttl_ms: u64,
    pub membership_epoch: u64,
    pub sender_ephemeral_x25519_pk: [u8; 32],
    pub payload_nonce: [u8; 12],
    pub recipients: Vec<WrappedEpochKey>,
}
impl EnvelopeHeader {
    fn validate(&self) -> Result<(), CodecError> {
        if self.version != 1
            || self.cipher_suite != 0
            || self.publisher == Name(0)
            || self.sender_ephemeral_x25519_pk == [0; 32]
            || self.recipients.is_empty()
            || self.recipients.len() > MAX_ENVELOPE_RECIPIENTS
            || self.recipients[0].recipient == Name(0)
            || self
                .recipients
                .windows(2)
                .any(|w| w[0].recipient >= w[1].recipient)
        {
            return Err(invalid("invalid BP envelope header or recipients"));
        }
        lifetime(self.issued_at_ms, self.ttl_ms)?;
        Ok(())
    }
    fn digest(&self, chain: &Checksum256, ciphertext: &[u8]) -> Result<Checksum256> {
        Ok(hash(&[
            ENVELOPE_DOMAIN,
            &chain.0,
            &self.to_fc_bytes()?,
            &hash(&[ciphertext]).0,
        ]))
    }
}
impl FcEncode for EnvelopeHeader {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.validate()?;
        w.write_u8(self.version);
        w.write_u8(self.cipher_suite);
        w.write_raw(&self.chain_id_prefix);
        self.publisher.fc_encode(w)?;
        w.write_u64(self.seq);
        w.write_u64(self.issued_at_ms);
        w.write_u64(self.ttl_ms);
        w.write_u64(self.membership_epoch);
        w.write_raw(&self.sender_ephemeral_x25519_pk);
        w.write_raw(&self.payload_nonce);
        self.recipients.fc_encode(w)
    }
}
impl FcDecode for EnvelopeHeader {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let h = Self {
            version: r.read_u8()?,
            cipher_suite: r.read_u8()?,
            chain_id_prefix: r.read_exact_array()?,
            publisher: Name::fc_decode(r)?,
            seq: u64::fc_decode(r)?,
            issued_at_ms: u64::fc_decode(r)?,
            ttl_ms: u64::fc_decode(r)?,
            membership_epoch: u64::fc_decode(r)?,
            sender_ephemeral_x25519_pk: r.read_exact_array()?,
            payload_nonce: r.read_exact_array()?,
            recipients: read_records(r, MAX_ENVELOPE_RECIPIENTS)?,
        };
        h.validate()?;
        Ok(h)
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireEncryptedBpEnvelope {
    pub ttl: u8,
    pub header: EnvelopeHeader,
    pub ciphertext: Vec<u8>,
    pub auth: BpPeeringAuth,
}
impl Deref for WireEncryptedBpEnvelope {
    type Target = EnvelopeHeader;
    fn deref(&self) -> &Self::Target {
        &self.header
    }
}

fn ciphertext_size(n: usize) -> Result<(), CodecError> {
    if !(aead::CHACHA20_POLY1305.tag_len()..=MAX_CIPHERTEXT).contains(&n) {
        return Err(invalid("invalid encrypted BP payload length"));
    }
    Ok(())
}

impl FcEncode for WireEncryptedBpEnvelope {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        relay_ttl(self.ttl)?;
        ciphertext_size(self.ciphertext.len())?;
        w.write_u8(self.ttl);
        self.header.fc_encode(w)?;
        w.write_bytes(&self.ciphertext)?;
        self.auth.fc_encode(w)
    }
}
impl FcDecode for WireEncryptedBpEnvelope {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let ttl = r.read_u8()?;
        relay_ttl(ttl)?;
        let header = EnvelopeHeader::fc_decode(r)?;
        let n = bounded_len(r, MAX_CIPHERTEXT)?;
        ciphertext_size(n)?;
        Ok(Self {
            ttl,
            header,
            ciphertext: r.read_exact(n)?.to_vec(),
            auth: BpPeeringAuth::fc_decode(r)?,
        })
    }
}

fn aead_key(key: &[u8]) -> Result<aead::LessSafeKey> {
    Ok(aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::CHACHA20_POLY1305, key)
            .map_err(|_| anyhow!("invalid BP AEAD key"))?,
    ))
}

fn wrapping_key(
    chain: &Checksum256,
    membership: u64,
    publisher: Name,
    recipient: &RecipientKey,
    secret: &LocalPeeringKey,
    other_public: &[u8; 32],
) -> Result<aead::LessSafeKey> {
    let shared = secret.0.diffie_hellman(&PublicKey::from(*other_public));
    ensure!(shared.was_contributory(), "non-contributory BP peering key");
    let mut salt = FcWriter::new();
    salt.write_raw(&chain.0);
    salt.write_u64(membership);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, salt.as_slice());
    let prk = salt.extract(shared.as_bytes());
    let mut info = FcWriter::new();
    info.write_raw(b"antelope-bp-wrap-v1");
    publisher.fc_encode(&mut info)?;
    recipient.producer.fc_encode(&mut info)?;
    info.write_u32(recipient.key_epoch);
    let infos = [info.as_slice()];
    let mut key = Zeroizing::new([0u8; 32]);
    prk.expand(&infos, hkdf::HKDF_SHA256)
        .and_then(|okm| okm.fill(&mut key[..]))
        .map_err(|_| anyhow!("BP wrap key derivation failed"))?;
    aead_key(&key[..])
}

fn wrap_aad(publisher: Name, recipient: Name, seq: u64) -> [u8; 24] {
    let mut aad = [0; 24];
    aad[..8].copy_from_slice(&publisher.0.to_le_bytes());
    aad[8..16].copy_from_slice(&recipient.0.to_le_bytes());
    aad[16..].copy_from_slice(&seq.to_le_bytes());
    aad
}

impl WireEncryptedBpEnvelope {
    pub fn seal(
        chain: &Checksum256,
        ttl: u8,
        announcement: &BpEndpointAnnouncement,
        recipients: &[RecipientKey],
        sign: impl FnOnce(&Checksum256) -> Result<BpPeeringAuth>,
    ) -> Result<Self> {
        relay_ttl(ttl)?;
        announcement.validate()?;
        ensure!(
            (1..=MAX_ENVELOPE_RECIPIENTS).contains(&recipients.len()),
            "invalid BP recipient count"
        );
        let mut recipients = recipients.to_vec();
        recipients.sort_by_key(|r| r.producer);
        ensure!(
            recipients[0].producer != Name(0)
                && !recipients
                    .windows(2)
                    .any(|w| w[0].producer == w[1].producer),
            "duplicate or empty BP recipient"
        );
        let ephemeral = LocalPeeringKey::generate()?;
        let mut dek = Zeroizing::new([0; 32]);
        let mut payload_nonce = [0; 12];
        getrandom::fill(&mut dek[..])
            .and_then(|_| getrandom::fill(&mut payload_nonce))
            .map_err(|_| anyhow!("BP envelope entropy unavailable"))?;
        let mut slots = Vec::with_capacity(recipients.len());
        for r in recipients {
            let key = wrapping_key(
                chain,
                announcement.membership_epoch,
                announcement.producer,
                &r,
                &ephemeral,
                &r.peering_x25519_pk,
            )?;
            let mut wrapped_dek = Zeroizing::new([0; 48]);
            wrapped_dek[..32].copy_from_slice(&dek[..]);
            let tag = key
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key([0; 12]),
                    aead::Aad::from(wrap_aad(
                        announcement.producer,
                        r.producer,
                        announcement.seq,
                    )),
                    &mut wrapped_dek[..32],
                )
                .map_err(|_| anyhow!("BP DEK wrapping failed"))?;
            wrapped_dek[32..].copy_from_slice(tag.as_ref());
            slots.push(WrappedEpochKey {
                recipient: r.producer,
                recipient_key_epoch: r.key_epoch,
                wrapped_dek: *wrapped_dek,
            });
        }
        let header = EnvelopeHeader {
            version: 1,
            cipher_suite: 0,
            chain_id_prefix: chain.0[..8].try_into().unwrap(),
            publisher: announcement.producer,
            seq: announcement.seq,
            issued_at_ms: announcement.issued_at_ms,
            ttl_ms: announcement.ttl_ms,
            membership_epoch: announcement.membership_epoch,
            sender_ephemeral_x25519_pk: ephemeral.public_key(),
            payload_nonce,
            recipients: slots,
        };
        let mut ciphertext = Zeroizing::new(announcement.to_fc_bytes()?);
        aead_key(&dek[..])?
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(payload_nonce),
                aead::Aad::from(header.to_fc_bytes()?),
                &mut *ciphertext,
            )
            .map_err(|_| anyhow!("BP payload encryption failed"))?;
        let auth = sign(&header.digest(chain, &ciphertext)?)?;
        Ok(Self {
            ttl,
            header,
            ciphertext: std::mem::take(&mut *ciphertext),
            auth,
        })
    }

    /// Verify the encrypt-then-sign transcript before any unwrap or payload decryption.
    pub fn verify(
        &self,
        chain: &Checksum256,
        membership_epoch: u64,
        now_ms: u64,
        verify: impl FnOnce(Name, &Checksum256, &BpPeeringAuth) -> Result<()>,
    ) -> Result<VerifiedEnvelope<'_>> {
        relay_ttl(self.ttl)?;
        self.header.validate()?;
        ciphertext_size(self.ciphertext.len())?;
        let expires = lifetime(self.issued_at_ms, self.ttl_ms)?;
        ensure!(
            self.chain_id_prefix == chain.0[..8]
                && self.membership_epoch == membership_epoch
                && current_lifetime(self.issued_at_ms, expires, now_ms),
            "BP envelope outside current membership, chain or time window"
        );
        verify(
            self.publisher,
            &self.header.digest(chain, &self.ciphertext)?,
            &self.auth,
        )?;
        Ok(VerifiedEnvelope {
            wire: self,
            chain: *chain,
        })
    }
}
pub struct VerifiedEnvelope<'a> {
    wire: &'a WireEncryptedBpEnvelope,
    chain: Checksum256,
}
impl VerifiedEnvelope<'_> {
    pub fn open(
        &self,
        recipient: Name,
        key_epoch: u32,
        secret: &LocalPeeringKey,
    ) -> Result<Option<BpEndpointAnnouncement>> {
        let env = self.wire;
        let Ok(i) = env
            .recipients
            .binary_search_by_key(&recipient, |r| r.recipient)
        else {
            return Ok(None);
        };
        let slot = &env.recipients[i];
        if slot.recipient_key_epoch != key_epoch {
            return Ok(None);
        }
        let r = RecipientKey {
            producer: recipient,
            key_epoch,
            peering_x25519_pk: secret.public_key(),
        };
        let key = wrapping_key(
            &self.chain,
            env.membership_epoch,
            env.publisher,
            &r,
            secret,
            &env.sender_ephemeral_x25519_pk,
        )?;
        let mut wrapped = Zeroizing::new(slot.wrapped_dek);
        let dek = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key([0; 12]),
                aead::Aad::from(wrap_aad(env.publisher, recipient, env.seq)),
                &mut wrapped[..],
            )
            .map_err(|_| anyhow!("BP DEK authentication failed"))?;
        let mut ciphertext = Zeroizing::new(env.ciphertext.clone());
        let plain = aead_key(dek)?
            .open_in_place(
                aead::Nonce::assume_unique_for_key(env.payload_nonce),
                aead::Aad::from(env.header.to_fc_bytes()?),
                &mut ciphertext,
            )
            .map_err(|_| anyhow!("BP payload authentication failed"))?;
        let mut reader = FcReader::new(plain);
        let a = BpEndpointAnnouncement::fc_decode(&mut reader)?;
        ensure!(
            reader.remaining() == 0
                && a.producer == env.publisher
                && a.seq == env.seq
                && a.issued_at_ms == env.issued_at_ms
                && a.ttl_ms == env.ttl_ms
                && a.membership_epoch == env.membership_epoch,
            "BP plaintext and signed header differ"
        );
        Ok(Some(a))
    }
}

#[cfg(test)]
mod tests {
    use super::super::auth::SentryPeeringCert;
    use super::*;
    use antelope_crypto::PrivateKey;
    use antelope_primitives::{
        BlockSigningAuthority, BlockSigningAuthorityV0, KeyWeight, ProducerAuthority,
        ProducerAuthoritySchedule,
    };

    const CHAIN: Checksum256 = Checksum256([11; 32]);
    const PUBLISHER: Name = Name(7);
    const NOW: u64 = 1000;
    const MEMBERSHIP: u64 = 9 << 32;

    struct Identity {
        cert: SentryPeeringCert,
        sentry: PrivateKey,
        active: ProducerAuthoritySchedule,
    }
    impl Identity {
        fn new() -> Self {
            let issuer = PrivateKey::from_k1_bytes([3; 32]).unwrap();
            let sentry = PrivateKey::from_k1_bytes([4; 32]).unwrap();
            let mut cert = SentryPeeringCert {
                version: 1,
                chain_id_prefix: [11; 8],
                producer: PUBLISHER,
                sentry_peering_pubkey: sentry.public_key(),
                not_before_ms: 1,
                not_after_ms: 9000,
                cert_seq: 1,
                revoked_before_seq: 0,
                issuer_kind: 0,
                signatures: vec![],
            };
            cert.signatures
                .push(issuer.sign_digest(&cert.digest(&CHAIN).unwrap()).unwrap());
            let active = ProducerAuthoritySchedule {
                version: 9,
                producers: vec![ProducerAuthority {
                    producer_name: PUBLISHER,
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: 1,
                        keys: vec![KeyWeight {
                            key: issuer.public_key(),
                            weight: 1,
                        }],
                    }),
                }],
            };
            Self {
                cert,
                sentry,
                active,
            }
        }
        fn sign(&self, d: &Checksum256) -> Result<BpPeeringAuth> {
            Ok(BpPeeringAuth::DelegatedSentryCert {
                cert: self.cert.clone(),
                live_signature: self.sentry.sign_digest(d)?,
            })
        }
        fn check(&self, n: Name, d: &Checksum256, a: &BpPeeringAuth) -> Result<()> {
            a.verify(n, d, &CHAIN, &self.active, NOW, 0)
        }
    }
    fn announcement() -> BpEndpointAnnouncement {
        BpEndpointAnnouncement {
            version: 1,
            producer: PUBLISHER,
            seq: 15,
            issued_at_ms: NOW,
            ttl_ms: 2000,
            membership_epoch: MEMBERSHIP,
            drain_old_after_ms: 15_000,
            endpoints: vec![BpEndpoint {
                addr: BpEndpointAddr::DnsName {
                    host: "sentry.example.test".into(),
                    port: 9876,
                },
                role: BpEndpointRole::Sentry,
                priority: 1,
                region_hint: *b"eu-fra\0\0",
                transport_flags: 1,
            }],
        }
    }
    fn recipient(n: Name, epoch: u32, k: &LocalPeeringKey) -> RecipientKey {
        RecipientKey {
            producer: n,
            key_epoch: epoch,
            peering_x25519_pk: k.public_key(),
        }
    }

    #[test]
    fn signed_key_binds_full_chain_issuer_epoch_and_lifetime_but_remains_relayable() {
        let id = Identity::new();
        let key = recipient(PUBLISHER, 12, &LocalPeeringKey::generate().unwrap());
        let signed =
            SignedBpPeeringKey::sign(&CHAIN, 3, key, NOW, NOW + 3000, |d| id.sign(d)).unwrap();
        let mut relay =
            SignedBpPeeringKey::from_fc_bytes_exact(&signed.to_fc_bytes().unwrap(), "peering key")
                .unwrap();
        relay.ttl -= 1;
        let verify = |n: Name, d: &Checksum256, a: &BpPeeringAuth| id.check(n, d, a);
        assert_eq!(relay.verify(&CHAIN, NOW, verify).unwrap(), key);
        assert!(relay.verify(&CHAIN, NOW - 1, verify).is_ok());
        assert!(relay.verify(&CHAIN, NOW + 3000, verify).is_err());
        let mut other = CHAIN;
        other.0[31] ^= 1;
        assert!(relay.verify(&other, NOW, verify).is_err());
        relay.body.key_epoch += 1;
        assert!(relay.verify(&CHAIN, NOW, verify).is_err());
    }

    #[test]
    fn signed_objects_tolerate_five_seconds_future_issue_but_never_extend_expiry() {
        let id = Identity::new();
        let target = recipient(PUBLISHER, 1, &LocalPeeringKey::generate().unwrap());
        let issued = NOW + 5001;
        let expires = issued + 1000;
        let signed =
            SignedBpPeeringKey::sign(&CHAIN, 1, target, issued, expires, |d| id.sign(d)).unwrap();
        let mut payload = announcement();
        payload.issued_at_ms = issued;
        payload.ttl_ms = expires - issued;
        let env =
            WireEncryptedBpEnvelope::seal(&CHAIN, 1, &payload, &[target], |d| id.sign(d)).unwrap();
        for (clock, accepted) in [
            (NOW, false),
            (NOW + 1, true),
            (expires - 1, true),
            (expires, false),
        ] {
            let verify = |n: Name, d: &Checksum256, a: &BpPeeringAuth| id.check(n, d, a);
            assert_eq!(signed.verify(&CHAIN, clock, verify).is_ok(), accepted);
            assert_eq!(
                env.verify(&CHAIN, MEMBERSHIP, clock, verify).is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn independent_recipient_keys_open_only_authenticated_wrapped_endpoints() {
        let id = Identity::new();
        let (a, b) = (
            LocalPeeringKey::generate().unwrap(),
            LocalPeeringKey::generate().unwrap(),
        );
        let targets = [recipient(Name(24), 1, &a), recipient(Name(12), 2, &b)];
        let orig = announcement();
        let env =
            WireEncryptedBpEnvelope::seal(&CHAIN, 5, &orig, &targets, |d| id.sign(d)).unwrap();
        let wire = env.to_fc_bytes().unwrap();
        assert!(wire.len() < 16384);
        assert!(!wire.windows(19).any(|w| w == b"sentry.example.test"));
        let mut relay =
            WireEncryptedBpEnvelope::from_fc_bytes_exact(&wire, "endpoint envelope").unwrap();
        relay.ttl -= 1;
        assert_eq!(relay.recipients[0].recipient, Name(12));
        let check = |n: Name, d: &Checksum256, a: &BpPeeringAuth| id.check(n, d, a);
        let verified = relay.verify(&CHAIN, MEMBERSHIP, NOW, check).unwrap();
        assert_eq!(verified.open(Name(24), 1, &a).unwrap(), Some(orig.clone()));
        assert_eq!(verified.open(Name(12), 2, &b).unwrap(), Some(orig.clone()));
        assert!(verified.open(Name(12), 2, &a).is_err());
        assert!(verified.open(Name(12), 3, &b).unwrap().is_none());
        assert!(verified.open(Name(99), 2, &b).unwrap().is_none());
        assert!(relay.verify(&CHAIN, MEMBERSHIP + 1, NOW, check).is_err());
        assert!(relay.verify(&CHAIN, MEMBERSHIP, NOW + 2000, check).is_err());
        let fresh =
            WireEncryptedBpEnvelope::seal(&CHAIN, 5, &orig, &targets, |d| id.sign(d)).unwrap();
        assert_ne!(
            fresh.sender_ephemeral_x25519_pk,
            env.sender_ephemeral_x25519_pk
        );
        assert_ne!(fresh.ciphertext, env.ciphertext);
        relay.ciphertext[0] ^= 1;
        assert!(relay.verify(&CHAIN, MEMBERSHIP, NOW, check).is_err());
        relay.ciphertext[0] ^= 1;
        relay.header.recipients[0].wrapped_dek[0] ^= 1;
        assert!(relay.verify(&CHAIN, MEMBERSHIP, NOW, check).is_err());
    }
    #[test]
    fn wrap_matches_an_independent_x25519_hkdf_chacha20_poly1305_vector() {
        // Produced independently using Node's OpenSSL-backed crypto primitives and
        // explicit LE 32/64-bit buffers for each RFC transcript field.
        let sender = LocalPeeringKey(StaticSecret::from([0x11; 32]));
        let receiver = LocalPeeringKey(StaticSecret::from([0x22; 32]));
        let recipient = recipient(Name(12), 2, &receiver);
        let key = wrapping_key(
            &CHAIN,
            MEMBERSHIP,
            PUBLISHER,
            &recipient,
            &sender,
            &receiver.public_key(),
        )
        .unwrap();
        let mut wrapped = vec![0x33; 32];
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key([0; 12]),
            aead::Aad::from(wrap_aad(PUBLISHER, recipient.producer, 15)),
            &mut wrapped,
        )
        .unwrap();
        assert_eq!(
            hex::encode(wrapped),
            "2110b13d026d3a647e4af8f8a473e028425d01c29f77526037c8cd404b26ce28fd67755c97e56261cec01b1f59f95aea"
        );
    }

    #[test]
    fn largest_dns_announcement_and_full_recipient_set_fit_the_frame() {
        let id = Identity::new();
        let mut a = announcement();
        let prototype = a.endpoints[0].clone();
        a.endpoints = (0..8)
            .map(|i| {
                let labels = [
                    format!("{i}{}", "a".repeat(62)),
                    "b".repeat(63),
                    "c".repeat(63),
                    "d".repeat(61),
                ];
                BpEndpoint {
                    addr: BpEndpointAddr::DnsName {
                        host: labels.join("."),
                        port: 9876,
                    },
                    ..prototype.clone()
                }
            })
            .collect();
        let recipients = (1..=64)
            .map(|i| {
                recipient(
                    Name(i),
                    1,
                    &LocalPeeringKey(StaticSecret::from([i as u8; 32])),
                )
            })
            .collect::<Vec<_>>();
        let envelope =
            WireEncryptedBpEnvelope::seal(&CHAIN, 1, &a, &recipients, |d| id.sign(d)).unwrap();
        let encoded = envelope.to_fc_bytes().unwrap();
        assert!(encoded.len() + 2 <= 16_384);
        let decoded =
            WireEncryptedBpEnvelope::from_fc_bytes_exact(&encoded, "endpoint envelope").unwrap();
        let verified = decoded
            .verify(&CHAIN, MEMBERSHIP, NOW, |n, d, s| id.check(n, d, s))
            .unwrap();
        assert_eq!(
            verified
                .open(Name(64), 1, &LocalPeeringKey(StaticSecret::from([64; 32])))
                .unwrap(),
            Some(a)
        );
    }

    #[test]
    fn record_bounds_and_noncontributory_keys_are_rejected() {
        let id = Identity::new();
        let mut a = announcement();
        let k = recipient(PUBLISHER, 1, &LocalPeeringKey::generate().unwrap());
        let bad = RecipientKey {
            peering_x25519_pk: [0; 32],
            ..k
        };
        assert!(WireEncryptedBpEnvelope::seal(&CHAIN, 1, &a, &[bad], |d| id.sign(d)).is_err());
        let mut order_one = bad;
        order_one.peering_x25519_pk[0] = 1;
        assert!(order_one.validate_public_key().is_err());
        assert!(
            SignedBpPeeringKey::sign(&CHAIN, 1, order_one, NOW, NOW + 1, |d| id.sign(d)).is_err()
        );
        assert!(WireEncryptedBpEnvelope::seal(&CHAIN, 1, &a, &[k, k], |d| id.sign(d)).is_err());
        assert!(WireEncryptedBpEnvelope::seal(&CHAIN, 1, &a, &[k; 65], |d| id.sign(d)).is_err());
        let mut encoded = a.to_fc_bytes().unwrap();
        let endpoints_offset = 1 + 8 * 5 + 4;
        encoded.splice(endpoints_offset..=endpoints_offset, [0x81, 0]);
        assert!(
            BpEndpointAnnouncement::from_fc_bytes_exact(&encoded, "endpoint announcement").is_err()
        );
        a.ttl_ms = MAX_LIFETIME_MS + 1;
        assert!(a.to_fc_bytes().is_err());
        for host in [
            "",
            "test..example",
            "Bad.Example",
            "-bad.test",
            "bad-.test",
            "bad/test",
        ] {
            assert!(
                BpEndpointAddr::DnsName {
                    host: host.into(),
                    port: 80
                }
                .to_fc_bytes()
                .is_err()
            );
        }
        assert!(
            BpEndpointAddr::Ipv4 {
                ip: [127, 0, 0, 1],
                port: 0
            }
            .to_fc_bytes()
            .is_err()
        );
    }
}

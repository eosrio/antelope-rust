//! Delegated sentry credentials and directional challenge proofs (RFC §9.1).
use std::{fs::File, io::Read, path::Path};

use antelope_crypto::{
    CanonicalCheckMode, PrivateKey, ed25519_public_key_from_seed, parse_public_key_str, recover_ed,
    recover_k1, recover_r1, sha256, sign_ed_wire, validate_ed_public_key,
};
use antelope_primitives::{
    BlockSigningAuthority, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, Name,
    ProducerAuthoritySchedule, WirePublicKey, WireSignature,
};
use anyhow::{Context, Result, anyhow, ensure};
use zeroize::Zeroizing;

const SKEW_MS: u64 = 30_000;
pub(super) const DAY_MS: u64 = 86_400_000;
const MAX_ISSUER_SIGNATURES: usize = 8;
const CERT_DOMAIN: &[u8] = b"antelope-sentry-cert-v1\0";
const AUTH_DOMAIN: &[u8] = b"antelope-bp-auth-v2\0";

fn invalid(reason: &'static str) -> CodecError {
    CodecError::InvalidValue { reason }
}

fn read_key(r: &mut FcReader<'_>) -> Result<WirePublicKey, CodecError> {
    // Each supported tag is a single canonical varuint byte.
    match r.read_u8()? {
        0 => Ok(WirePublicKey::K1(r.read_exact_array()?)),
        1 => Ok(WirePublicKey::R1(r.read_exact_array()?)),
        4 => Ok(WirePublicKey::Ed(r.read_exact_array()?)),
        _ => Err(invalid("unsupported sentry public key type")),
    }
}

fn read_sig(r: &mut FcReader<'_>) -> Result<WireSignature, CodecError> {
    match r.read_u8()? {
        0 => Ok(WireSignature::K1(r.read_exact_array()?)),
        1 => Ok(WireSignature::R1(r.read_exact_array()?)),
        4 => Ok(WireSignature::Ed(r.read_exact_array()?)),
        _ => Err(invalid("unsupported peering signature type")),
    }
}

fn write_sig(w: &mut FcWriter, sig: &WireSignature) -> Result<(), CodecError> {
    match sig {
        WireSignature::K1(_) | WireSignature::R1(_) | WireSignature::Ed(_) => sig.fc_encode(w),
        _ => Err(invalid("unsupported peering signature type")),
    }
}

fn recover(digest: &Checksum256, sig: &WireSignature) -> Result<WirePublicKey> {
    Ok(match sig {
        WireSignature::K1(s) => {
            WirePublicKey::K1(recover_k1(digest, s, CanonicalCheckMode::EnforceCanonical)?)
        }
        WireSignature::R1(s) => WirePublicKey::R1(recover_r1(digest, s)?),
        WireSignature::Ed(s) => WirePublicKey::Ed(recover_ed(digest, s)?),
        _ => anyhow::bail!("unsupported peering signature type"),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentryPeeringCert {
    pub version: u8,
    pub chain_id_prefix: [u8; 8],
    pub producer: Name,
    pub sentry_peering_pubkey: WirePublicKey,
    pub not_before_ms: u64,
    pub not_after_ms: u64,
    pub cert_seq: u64,
    pub revoked_before_seq: u64,
    /// 0 = one active producer signature, 3 = extended weighted active producer signatures.
    pub issuer_kind: u8,
    pub signatures: Vec<WireSignature>,
}

impl SentryPeeringCert {
    fn check_body(&self) -> Result<(), CodecError> {
        if self.version != 1
            || self.producer == Name(0)
            || self.cert_seq == 0
            || self.revoked_before_seq > self.cert_seq
            || self.not_after_ms <= self.not_before_ms
            || self.not_after_ms - self.not_before_ms > 365 * DAY_MS
            || !matches!(self.issuer_kind, 0 | 3)
        {
            return Err(invalid("invalid sentry certificate fields"));
        }
        if !matches!(
            self.sentry_peering_pubkey,
            WirePublicKey::K1(_) | WirePublicKey::R1(_) | WirePublicKey::Ed(_)
        ) {
            return Err(invalid("unsupported sentry public key"));
        }
        Ok(())
    }

    fn write_body(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.check_body()?;
        w.write_u8(self.version);
        w.write_raw(&self.chain_id_prefix);
        self.producer.fc_encode(w)?;
        self.sentry_peering_pubkey.fc_encode(w)?;
        w.write_u64(self.not_before_ms);
        w.write_u64(self.not_after_ms);
        w.write_u64(self.cert_seq);
        w.write_u64(self.revoked_before_seq);
        w.write_u8(self.issuer_kind);
        Ok(())
    }

    fn check_count(&self) -> Result<(), CodecError> {
        match (self.issuer_kind, self.signatures.len()) {
            (0, 1) | (3, 2..=MAX_ISSUER_SIGNATURES) => Ok(()),
            _ => Err(invalid("invalid sentry certificate issuer proof count")),
        }
    }

    pub(super) fn digest(&self, chain: &Checksum256) -> Result<Checksum256> {
        let mut w = FcWriter::new();
        w.write_raw(CERT_DOMAIN);
        w.write_raw(chain.as_bytes());
        self.write_body(&mut w)?;
        Ok(sha256(w.as_slice()))
    }

    pub fn verify(
        &self,
        chain: &Checksum256,
        active: &ProducerAuthoritySchedule,
        now_ms: u64,
        floor: u64,
    ) -> Result<()> {
        self.check_body().context(MalformedCredential)?;
        self.check_count().context(MalformedCredential)?;
        ensure!(
            self.chain_id_prefix == chain.as_bytes()[..8],
            "sentry certificate chain mismatch"
        );
        ensure!(
            self.not_before_ms <= now_ms.saturating_add(SKEW_MS)
                && now_ms <= self.not_after_ms.saturating_add(SKEW_MS),
            "sentry certificate outside its validity period"
        );
        ensure!(self.cert_seq >= floor, "sentry certificate revoked");
        let issuer = active
            .producers
            .iter()
            .find(|p| p.producer_name == self.producer)
            .context("sentry issuer is not an active producer")?;
        let BlockSigningAuthority::V0(authority) = &issuer.authority;
        ensure!(
            authority.threshold > 0 && self.signatures.len() <= authority.keys.len(),
            "invalid issuer authority or signature count"
        );
        let digest = self.digest(chain)?;
        let mut previous = None;
        let mut weight = 0u32;
        for sig in &self.signatures {
            let key = recover(&digest, sig).context(MalformedCredential)?;
            if previous.as_ref().is_some_and(|p| p >= &key) {
                return Err(
                    anyhow!("issuer signatures must be ordered by unique public key")
                        .context(MalformedCredential),
                );
            }
            let entry = authority
                .keys
                .iter()
                .find(|k| k.key == key && k.weight > 0)
                .context("unexpected certificate issuer key")?;
            weight += u32::from(entry.weight);
            previous = Some(key);
        }
        ensure!(
            weight >= authority.threshold,
            "certificate signatures do not satisfy active issuer authority"
        );
        Ok(())
    }
}

impl FcEncode for SentryPeeringCert {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.check_count()?;
        self.write_body(w)?;
        if self.issuer_kind == 3 {
            w.write_u8(self.signatures.len() as u8);
        }
        for sig in &self.signatures {
            write_sig(w, sig)?;
        }
        Ok(())
    }
}

impl FcDecode for SentryPeeringCert {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let mut cert = Self {
            version: r.read_u8()?,
            chain_id_prefix: r.read_exact_array()?,
            producer: Name::fc_decode(r)?,
            sentry_peering_pubkey: read_key(r)?,
            not_before_ms: u64::fc_decode(r)?,
            not_after_ms: u64::fc_decode(r)?,
            cert_seq: u64::fc_decode(r)?,
            revoked_before_seq: u64::fc_decode(r)?,
            issuer_kind: r.read_u8()?,
            signatures: Vec::new(),
        };
        cert.check_body()?;
        let count = if cert.issuer_kind == 0 {
            1
        } else {
            let n = usize::from(r.read_u8()?);
            if !(2..=MAX_ISSUER_SIGNATURES).contains(&n) {
                return Err(invalid("invalid extended issuer signature count"));
            }
            n
        };
        cert.signatures = (0..count).map(|_| read_sig(r)).collect::<Result<_, _>>()?;
        Ok(cert)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BpPeeringAuth {
    DelegatedSentryCert {
        cert: SentryPeeringCert,
        live_signature: WireSignature,
    },
}

/// A certificate no honest issuer produces: invalid fields, a wrong number of issuer
/// signatures, a signature that does not parse, or signatures out of order.
///
/// A certificate signed by a key that is not in the issuer's current authority is not
/// marked. A made-up certificate looks the same as one whose issuer rotated its keys, and
/// checking it stops at the first signature, so it costs one key recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MalformedCredential;

impl std::fmt::Display for MalformedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("malformed sentry certificate")
    }
}

/// Whether a failed proof or certificate check says the peer misbehaved, as opposed to a
/// clock, a schedule, a key or this node's own state having changed.
#[must_use]
pub fn is_forged_or_malformed(err: &anyhow::Error) -> bool {
    err.downcast_ref::<InvalidLiveSignature>().is_some()
        || err.downcast_ref::<MalformedCredential>().is_some()
}

/// A proof whose certificate is valid but whose live signature is not by the certified key
/// over this session's transcript. Unlike the other verification failures, an honest peer
/// cannot produce it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidLiveSignature;

impl std::fmt::Display for InvalidLiveSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid live sentry signature")
    }
}

impl BpPeeringAuth {
    pub fn cert(&self) -> &SentryPeeringCert {
        let Self::DelegatedSentryCert { cert, .. } = self;
        cert
    }
    pub fn verify(
        &self,
        expected: Name,
        digest: &Checksum256,
        chain: &Checksum256,
        active: &ProducerAuthoritySchedule,
        now_ms: u64,
        floor: u64,
    ) -> Result<()> {
        let Self::DelegatedSentryCert {
            cert,
            live_signature,
        } = self;
        ensure!(
            expected == cert.producer,
            "sentry credential producer mismatch"
        );
        cert.verify(chain, active, now_ms, floor)?;
        // The certificate is valid at this point, so a live signature that does not match
        // means its holder did not sign this session: the proof was replayed, relayed or
        // made up. Every failure above can also happen to an honest peer (a clock, a
        // schedule or a key that changed), so only this one is marked.
        let signer = recover(digest, live_signature).context(InvalidLiveSignature)?;
        if signer != cert.sentry_peering_pubkey {
            return Err(anyhow!("live signature is not by the certified sentry key")
                .context(InvalidLiveSignature));
        }
        Ok(())
    }
}

impl FcEncode for BpPeeringAuth {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        let Self::DelegatedSentryCert {
            cert,
            live_signature,
        } = self;
        w.write_u8(0);
        cert.fc_encode(w)?;
        write_sig(w, live_signature)
    }
}
impl FcDecode for BpPeeringAuth {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        if r.read_u8()? != 0 {
            return Err(invalid("unsupported peering authentication kind"));
        }
        Ok(Self::DelegatedSentryCert {
            cert: SentryPeeringCert::fc_decode(r)?,
            live_signature: read_sig(r)?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthChallenge {
    pub version: u8,
    pub challenge_nonce: [u8; 32],
    pub timestamp_ms: u64,
}
impl AuthChallenge {
    pub fn fresh(now_ms: u64) -> Result<Self> {
        let mut challenge_nonce = [0; 32];
        getrandom::fill(&mut challenge_nonce)
            .map_err(|_| anyhow!("peering challenge entropy unavailable"))?;
        Ok(Self {
            version: 1,
            challenge_nonce,
            timestamp_ms: now_ms,
        })
    }
    pub fn validate(&self, now_ms: u64) -> Result<()> {
        ensure!(
            self.version == 1
                && self.challenge_nonce != [0; 32]
                && self.timestamp_ms.abs_diff(now_ms) <= SKEW_MS,
            "invalid or stale peering challenge"
        );
        Ok(())
    }
}
impl FcEncode for AuthChallenge {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        if self.version != 1 || self.challenge_nonce == [0; 32] {
            return Err(invalid("invalid peering challenge"));
        }
        w.write_u8(self.version);
        w.write_raw(&self.challenge_nonce);
        w.write_u64(self.timestamp_ms);
        Ok(())
    }
}
impl FcDecode for AuthChallenge {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let c = Self {
            version: r.read_u8()?,
            challenge_nonce: r.read_exact_array()?,
            timestamp_ms: u64::fc_decode(r)?,
        };
        if c.version != 1 || c.challenge_nonce == [0; 32] {
            return Err(invalid("invalid peering challenge"));
        }
        Ok(c)
    }
}

/// Which end of the TCP connection a proof's signer is on.
///
/// Both ends run the same prelude and node IDs come from the unauthenticated handshake, so
/// without this a proof made by one listener is exactly what a second listener expects from
/// its own peer: someone holding no credential could dial two listeners, claim each one's
/// node ID to the other, and pass each listener's proof to the other. A listener's proof
/// says `Listener`, and a listener only accepts `Dialer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthRole {
    /// Opened the connection.
    Dialer = 1,
    /// Accepted the connection.
    Listener = 2,
}
impl AuthRole {
    pub fn opposite(self) -> Self {
        match self {
            Self::Dialer => Self::Listener,
            Self::Listener => Self::Dialer,
        }
    }
}

/// Construct from the validated handshake IDs, this socket's two fresh challenges and the
/// signer's end of the connection. The opposite endpoint verifies with the same
/// signer/verifier ordering and the opposite of its own role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthTranscript {
    pub signer_role: AuthRole,
    pub chain_id: Checksum256,
    pub signer_node_id: Checksum256,
    pub verifier_node_id: Checksum256,
    pub verifier_challenge_nonce: [u8; 32],
    pub signer_challenge_nonce: [u8; 32],
}
impl AuthTranscript {
    fn digest(
        &self,
        producer: Name,
        cert_seq: u64,
        pk: &[u8; 32],
        key_epoch: u32,
        ts: u64,
    ) -> Result<Checksum256> {
        ensure!(
            self.signer_node_id != self.verifier_node_id
                && self.signer_node_id != Checksum256::ZERO
                && self.verifier_node_id != Checksum256::ZERO,
            "invalid directional handshake node IDs"
        );
        ensure!(
            self.signer_challenge_nonce != self.verifier_challenge_nonce
                && self.signer_challenge_nonce != [0; 32]
                && self.verifier_challenge_nonce != [0; 32],
            "invalid directional challenge nonces"
        );
        ensure!(*pk != [0; 32], "missing peering X25519 public key");
        let mut w = FcWriter::new();
        w.write_raw(AUTH_DOMAIN);
        w.write_u8(self.signer_role as u8);
        w.write_raw(self.chain_id.as_bytes());
        w.write_raw(self.signer_node_id.as_bytes());
        w.write_raw(self.verifier_node_id.as_bytes());
        w.write_raw(&self.verifier_challenge_nonce);
        w.write_raw(&self.signer_challenge_nonce);
        producer.fc_encode(&mut w)?;
        w.write_u64(cert_seq);
        w.write_raw(pk);
        w.write_u32(key_epoch);
        w.write_u64(ts);
        Ok(sha256(w.as_slice()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthProof {
    pub producer: Name,
    pub key_epoch: u32,
    pub peering_x25519_pk: [u8; 32],
    pub timestamp_ms: u64,
    pub auth: BpPeeringAuth,
}
impl AuthProof {
    pub fn verify(
        &self,
        t: &AuthTranscript,
        active: &ProducerAuthoritySchedule,
        now_ms: u64,
        floor: u64,
    ) -> Result<()> {
        ensure!(
            self.timestamp_ms.abs_diff(now_ms) <= SKEW_MS,
            "stale peering proof"
        );
        let digest = t.digest(
            self.producer,
            self.auth.cert().cert_seq,
            &self.peering_x25519_pk,
            self.key_epoch,
            self.timestamp_ms,
        )?;
        self.auth
            .verify(self.producer, &digest, &t.chain_id, active, now_ms, floor)
    }
}
impl FcEncode for AuthProof {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.producer.fc_encode(w)?;
        w.write_u32(self.key_epoch);
        w.write_raw(&self.peering_x25519_pk);
        w.write_u64(self.timestamp_ms);
        self.auth.fc_encode(w)
    }
}
impl FcDecode for AuthProof {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            producer: Name::fc_decode(r)?,
            key_epoch: u32::fc_decode(r)?,
            peering_x25519_pk: r.read_exact_array()?,
            timestamp_ms: u64::fc_decode(r)?,
            auth: BpPeeringAuth::fc_decode(r)?,
        })
    }
}

fn read_bounded(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut buf = Zeroizing::new(Vec::new());
    f.take((limit + 1) as u64).read_to_end(&mut buf)?;
    ensure!(buf.len() <= limit, "file exceeds size limit");
    Ok(buf)
}

pub(super) fn parse_sentry_public(s: &str) -> Result<WirePublicKey> {
    if let Some(hex) = s.strip_prefix("PUB_ED_") {
        let mut pk = [0; 32];
        hex::decode_to_slice(hex, &mut pk).map_err(|_| anyhow!("invalid sentry ED public key"))?;
        validate_ed_public_key(&pk)?;
        return Ok(WirePublicKey::Ed(pk));
    }
    let pk = parse_public_key_str(s).map_err(|_| anyhow!("invalid sentry public key"))?;
    ensure!(
        matches!(pk, WirePublicKey::K1(_) | WirePublicKey::R1(_)),
        "unsupported sentry public key"
    );
    Ok(pk)
}

pub(super) enum SigningKey {
    Ecdsa(PrivateKey),
    Ed(Zeroizing<[u8; 32]>),
}
impl SigningKey {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let raw = read_bounded(path, 4096)?;
        let mut lines = std::str::from_utf8(&raw)
            .map_err(|_| anyhow!("invalid key file encoding"))?
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'));
        let line = lines.next().context("empty key file")?;
        ensure!(lines.next().is_none(), "expected one private key per file");
        let (declared, s) = match line.split_once("=KEY:") {
            Some((pk, sk)) => (Some(parse_sentry_public(pk)?), sk),
            None => (None, line),
        };
        let key = if let Some(hex) = s.strip_prefix("ed25519-priv:") {
            let mut seed = Zeroizing::new([0u8; 32]);
            hex::decode_to_slice(hex, &mut *seed)
                .map_err(|_| anyhow!("invalid Ed25519 seed file"))?;
            Self::Ed(seed)
        } else {
            ensure!(
                s.starts_with("PVT_K1_") || s.starts_with("PVT_R1_") || s.starts_with('5'),
                "unsupported private key format"
            );
            Self::Ecdsa(PrivateKey::parse_str(s).map_err(|_| anyhow!("invalid private key file"))?)
        };
        ensure!(
            declared.is_none_or(|pk| pk == key.public_key()),
            "private key does not match the declared public key"
        );
        Ok(key)
    }
    pub(super) fn public_key(&self) -> WirePublicKey {
        match self {
            Self::Ecdsa(k) => k.public_key(),
            Self::Ed(s) => WirePublicKey::Ed(ed25519_public_key_from_seed(s)),
        }
    }
    pub(super) fn sign(&self, d: &Checksum256) -> Result<WireSignature> {
        match self {
            Self::Ecdsa(k) => Ok(k.sign_digest(d)?),
            Self::Ed(s) => Ok(WireSignature::Ed(sign_ed_wire(s, d))),
        }
    }
}

pub struct SentryIdentity {
    cert: SentryPeeringCert,
    key: SigningKey,
}
impl std::fmt::Debug for SentryIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SentryIdentity")
            .field("producer", &self.cert.producer)
            .field("cert_seq", &self.cert.cert_seq)
            .finish_non_exhaustive()
    }
}
impl SentryIdentity {
    pub fn load(cert_path: &Path, key_path: &Path) -> Result<Self> {
        let cert = SentryPeeringCert::from_fc_bytes_exact(
            &read_bounded(cert_path, 2048)?,
            "sentry certificate",
        )?;
        let key = SigningKey::load(key_path)?;
        ensure!(
            key.public_key() == cert.sentry_peering_pubkey,
            "sentry key does not match certificate"
        );
        Ok(Self { cert, key })
    }
    pub fn cert(&self) -> &SentryPeeringCert {
        &self.cert
    }
    pub fn sign(&self, digest: &Checksum256) -> Result<BpPeeringAuth> {
        Ok(BpPeeringAuth::DelegatedSentryCert {
            cert: self.cert.clone(),
            live_signature: self.key.sign(digest)?,
        })
    }
    pub fn prove(
        &self,
        t: &AuthTranscript,
        key_epoch: u32,
        peering_x25519_pk: [u8; 32],
        now_ms: u64,
    ) -> Result<AuthProof> {
        let digest = t.digest(
            self.cert.producer,
            self.cert.cert_seq,
            &peering_x25519_pk,
            key_epoch,
            now_ms,
        )?;
        Ok(AuthProof {
            producer: self.cert.producer,
            key_epoch,
            peering_x25519_pk,
            timestamp_ms: now_ms,
            auth: self.sign(&digest)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{BlockSigningAuthorityV0, KeyWeight, ProducerAuthority};
    const NOW: u64 = 110_000;

    fn transcript() -> AuthTranscript {
        AuthTranscript {
            signer_role: AuthRole::Dialer,
            chain_id: Checksum256([1; 32]),
            signer_node_id: Checksum256([2; 32]),
            verifier_node_id: Checksum256([3; 32]),
            verifier_challenge_nonce: [4; 32],
            signer_challenge_nonce: [5; 32],
        }
    }

    fn fixture() -> (SentryIdentity, ProducerAuthoritySchedule) {
        let k1 = PrivateKey::from_k1_bytes([0x13; 32]).unwrap();
        let r1 = PrivateKey::from_r1_bytes([0x21; 32]).unwrap();
        let key = SigningKey::Ed(Zeroizing::new([0x39; 32]));
        let mut cert = SentryPeeringCert {
            version: 1,
            chain_id_prefix: [1; 8],
            producer: Name(7),
            sentry_peering_pubkey: key.public_key(),
            not_before_ms: 100_000,
            not_after_ms: 210_000,
            cert_seq: 9,
            revoked_before_seq: 3,
            issuer_kind: 3,
            signatures: vec![],
        };
        let digest = cert.digest(&transcript().chain_id).unwrap();
        cert.signatures = vec![
            k1.sign_digest(&digest).unwrap(),
            r1.sign_digest(&digest).unwrap(),
        ];
        let authority = BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 3,
            keys: vec![
                KeyWeight {
                    key: k1.public_key(),
                    weight: 2,
                },
                KeyWeight {
                    key: r1.public_key(),
                    weight: 1,
                },
            ],
        });
        (
            SentryIdentity { cert, key },
            ProducerAuthoritySchedule {
                version: 4,
                producers: vec![ProducerAuthority {
                    producer_name: Name(7),
                    authority,
                }],
            },
        )
    }

    #[test]
    fn proof_binds_roles_nonces_chain_and_envelope_key() {
        let (id, active) = fixture();
        let t = transcript();
        // Independent SHA256 of the v2 transcript: domain, role byte 1 (dialer), then the RFC
        // fields (integers packed as <QQ, <IQ).
        assert_eq!(
            t.digest(Name(7), 9, &[6; 32], 8, NOW).unwrap().to_string(),
            "5761abee70cd27ca55d9ffccc46a233a9df2c601d18f756eb543b481d0250374"
        );
        let proof = id.prove(&t, 8, [6; 32], NOW).unwrap();
        let proof =
            AuthProof::from_fc_bytes_exact(&proof.to_fc_bytes().unwrap(), "peering proof").unwrap();
        proof.verify(&t, &active, NOW, 9).unwrap();
        for changed in [
            AuthTranscript {
                verifier_challenge_nonce: [11; 32],
                ..t.clone()
            },
            AuthTranscript {
                signer_challenge_nonce: [12; 32],
                ..t.clone()
            },
            AuthTranscript {
                signer_role: AuthRole::Listener,
                ..t.clone()
            },
            AuthTranscript {
                signer_node_id: t.verifier_node_id,
                verifier_node_id: t.signer_node_id,
                signer_challenge_nonce: t.verifier_challenge_nonce,
                verifier_challenge_nonce: t.signer_challenge_nonce,
                ..t.clone()
            },
            AuthTranscript {
                chain_id: {
                    let mut id = t.chain_id;
                    id.0[31] ^= 1;
                    id
                },
                ..t.clone()
            },
        ] {
            assert!(proof.verify(&changed, &active, NOW, 0).is_err());
        }
        for changed in [
            AuthProof {
                key_epoch: 9,
                ..proof.clone()
            },
            AuthProof {
                producer: Name(9),
                ..proof.clone()
            },
            AuthProof {
                peering_x25519_pk: [7; 32],
                ..proof.clone()
            },
            AuthProof {
                timestamp_ms: NOW - 1,
                ..proof.clone()
            },
        ] {
            assert!(changed.verify(&t, &active, NOW, 0).is_err());
        }
        assert!(proof.verify(&t, &active, NOW + SKEW_MS + 1, 0).is_err());
        assert!(proof.verify(&t, &active, NOW, 10).is_err());
    }

    #[test]
    fn credential_enforces_active_weight_lifetime_and_canonical_bounds() {
        let (id, mut active) = fixture();
        let chain = transcript().chain_id;
        let cert = id.cert();
        cert.verify(&chain, &active, cert.not_before_ms - SKEW_MS, 0)
            .unwrap();
        assert!(
            cert.verify(&chain, &active, cert.not_before_ms - SKEW_MS - 1, 0)
                .is_err()
        );
        cert.verify(&chain, &active, cert.not_after_ms + SKEW_MS, 0)
            .unwrap();
        assert!(
            cert.verify(&chain, &active, cert.not_after_ms + SKEW_MS + 1, 0)
                .is_err()
        );
        let mut changed = cert.clone();
        changed.signatures[1] = changed.signatures[0].clone();
        assert!(changed.verify(&chain, &active, NOW, 0).is_err());
        changed = cert.clone();
        changed.revoked_before_seq = 8;
        assert!(changed.verify(&chain, &active, NOW, 0).is_err());
        changed = cert.clone();
        changed.signatures.reverse();
        assert!(changed.verify(&chain, &active, NOW, 0).is_err());
        changed = cert.clone();
        changed.not_after_ms = changed.not_before_ms + 366 * DAY_MS;
        assert!(changed.to_fc_bytes().is_err());
        let mut bytes = cert.to_fc_bytes().unwrap();
        let sigcount = bytes.len() - 133;
        assert_eq!(bytes[sigcount], 2);
        bytes[sigcount] = 9;
        assert!(SentryPeeringCert::from_fc_bytes_exact(&bytes, "cert").is_err());
        bytes[sigcount] = 0x82;
        assert!(SentryPeeringCert::from_fc_bytes_exact(&bytes, "cert").is_err());
        let BlockSigningAuthority::V0(authority) = &mut active.producers[0].authority;
        authority.keys[0].weight = 1;
        assert!(cert.verify(&chain, &active, NOW, 0).is_err());
        active.producers.clear();
        assert!(cert.verify(&chain, &active, NOW, 0).is_err());
    }

    #[test]
    fn challenges_use_independent_fresh_session_nonces() {
        let a = AuthChallenge::fresh(NOW).unwrap();
        let b = AuthChallenge::fresh(NOW).unwrap();
        assert_ne!(a.challenge_nonce, b.challenge_nonce);
        a.validate(NOW + SKEW_MS).unwrap();
        assert!(a.validate(NOW + SKEW_MS + 1).is_err());
        let mut bytes = a.to_fc_bytes().unwrap();
        assert_eq!(bytes.len(), 41);
        bytes[0] = 2;
        assert!(AuthChallenge::from_fc_bytes_exact(&bytes, "challenge").is_err());
    }
}

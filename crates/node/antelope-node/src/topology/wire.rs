//! Canonical variant-15 payloads for the passive topology gossip protocol.
//! Phase 1 authenticates direct reports against the current producer schedule.

use std::collections::BTreeSet;

use antelope_crypto::{CanonicalCheckMode, recover_ed, recover_k1, recover_r1, sha256};
use antelope_primitives::{
    BlockSigningAuthority, Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter, Name,
    ProducerAuthoritySchedule, WirePublicKey, WireSignature,
};
use serde::Serialize;
use thiserror::Error;

/// Includes the one-byte variant-15 tag, excluding the four-byte outer TCP length.
pub const MAX_TOPOLOGY_REPORT_BYTES: usize = 4096;
pub const MAX_TOPOLOGY_EDGES: usize = 64;
pub const MAX_TOPOLOGY_TTL: u8 = 8;
const MAX_SIGNATURES: usize = 8;
const SIGNING_DOMAIN: &[u8] = b"antelope-topology-report-v1\0";

/// Fields are written in this order without padding (24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PeerEdgeMetric {
    pub peer_producer: Name,
    pub rtt_p50_ms: u16,
    pub rtt_p95_ms: u16,
    pub jitter_ms: u16,
    pub loss_bps: u16,
    pub block_prop_p50_ms: u16,
    pub block_prop_p95_ms: u16,
    pub vote_latency_p50_ms: u16,
    pub flags_and_samples: u16,
}

impl Default for PeerEdgeMetric {
    fn default() -> Self {
        Self {
            peer_producer: Name(0),
            rtt_p50_ms: u16::MAX,
            rtt_p95_ms: u16::MAX,
            jitter_ms: u16::MAX,
            loss_bps: 0,
            block_prop_p50_ms: u16::MAX,
            block_prop_p95_ms: u16::MAX,
            vote_latency_p50_ms: u16::MAX,
            flags_and_samples: 0,
        }
    }
}

impl PeerEdgeMetric {
    pub const DIRECT_P2P_PEER: u16 = 0x8000;
    pub const SAMPLE_MASK: u16 = 0x0fff;
    pub fn is_direct(&self) -> bool {
        self.flags_and_samples & Self::DIRECT_P2P_PEER != 0
    }
    pub fn sample_count(&self) -> u16 {
        self.flags_and_samples & Self::SAMPLE_MASK
    }
}

/// Local measurements of the reporting producer (24 bytes). The maximum value of each
/// metric means unavailable. The reserved field stays zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NodeSelfMetrics {
    pub apply_p50_us: u32,
    pub apply_p99_us: u32,
    pub apply_max_us: u32,
    pub vote_participation_bps: u16,
    pub head_lag_blocks: u16,
    pub missed_slots_epoch: u16,
    pub active_peers: u16,
    pub peak_cpu_skew_x100: u16,
    pub reserved: u16,
}

impl Default for NodeSelfMetrics {
    fn default() -> Self {
        Self {
            apply_p50_us: u32::MAX,
            apply_p99_us: u32::MAX,
            apply_max_us: u32::MAX,
            vote_participation_bps: u16::MAX,
            head_lag_blocks: u16::MAX,
            missed_slots_epoch: u16::MAX,
            active_peers: u16::MAX,
            peak_cpu_skew_x100: u16::MAX,
            reserved: 0,
        }
    }
}

// Keep a single field order for both directions of each fixed-width record.
macro_rules! fixed_record {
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
    };
}

fixed_record!(
    PeerEdgeMetric,
    peer_producer,
    rtt_p50_ms,
    rtt_p95_ms,
    jitter_ms,
    loss_bps,
    block_prop_p50_ms,
    block_prop_p95_ms,
    vote_latency_p50_ms,
    flags_and_samples
);
fixed_record!(
    NodeSelfMetrics,
    apply_p50_us,
    apply_p99_us,
    apply_max_us,
    vote_participation_bps,
    head_lag_blocks,
    missed_slots_epoch,
    active_peers,
    peak_cpu_skew_x100,
    reserved
);

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TopologyReportBody {
    pub version: u8,
    pub chain_id_prefix: [u8; 8],
    pub reporter: Name,
    pub epoch_id: u64,
    pub seq: u64,
    pub timestamp_ms: u64,
    pub schedule_version: u32,
    pub self_metrics: NodeSelfMetrics,
    pub edges: Vec<PeerEdgeMetric>,
}

impl TopologyReportBody {
    fn validate(&self) -> Result<(), CodecError> {
        if self.version != 1 || self.reporter == Name(0) {
            return Err(invalid("invalid topology report version or reporter"));
        }
        if self.self_metrics.reserved != 0
            || !matches!(
                self.self_metrics.vote_participation_bps,
                0..=10_000 | u16::MAX
            )
        {
            return Err(invalid("invalid topology self metrics"));
        }
        if self.edges.len() > MAX_TOPOLOGY_EDGES {
            return Err(invalid("too many topology edges"));
        }
        let mut previous = Name(0);
        for edge in &self.edges {
            if edge.peer_producer <= previous || edge.peer_producer == self.reporter {
                return Err(invalid(
                    "topology edges must be distinct, sorted, nonempty names other than reporter",
                ));
            }
            if edge.loss_bps > 10_000 || edge.flags_and_samples & 0x1000 != 0 {
                return Err(invalid("invalid topology edge metrics"));
            }
            previous = edge.peer_producer;
        }
        Ok(())
    }

    /// The full chain ID is signed even when two networks share the short routing prefix.
    pub fn signing_digest(&self, chain_id: &Checksum256) -> Result<Checksum256, CodecError> {
        let mut w = FcWriter::new();
        w.write_raw(SIGNING_DOMAIN);
        w.write_raw(chain_id.as_bytes());
        self.fc_encode(&mut w)?;
        Ok(sha256(w.as_slice()))
    }
}

impl FcEncode for TopologyReportBody {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.validate()?;
        w.write_u8(self.version);
        w.write_raw(&self.chain_id_prefix);
        self.reporter.fc_encode(w)?;
        w.write_u64(self.epoch_id);
        w.write_u64(self.seq);
        w.write_u64(self.timestamp_ms);
        w.write_u32(self.schedule_version);
        self.self_metrics.fc_encode(w)?;
        self.edges.fc_encode(w)
    }
}

impl FcDecode for TopologyReportBody {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let version = r.read_u8()?;
        let chain_id_prefix = r.read_exact_array()?;
        let reporter = Name::fc_decode(r)?;
        let epoch_id = u64::fc_decode(r)?;
        let seq = u64::fc_decode(r)?;
        let timestamp_ms = u64::fc_decode(r)?;
        let schedule_version = u32::fc_decode(r)?;
        let self_metrics = NodeSelfMetrics::fc_decode(r)?;
        // All v1 counts and tags are <128. Read their single canonical varuint byte,
        // so overlong aliases accepted by Spring's general-purpose FC decoder fail here.
        let count = usize::from(r.read_u8()?);
        if count > MAX_TOPOLOGY_EDGES {
            return Err(invalid("too many topology edges"));
        }
        let edges = (0..count)
            .map(|_| PeerEdgeMetric::fc_decode(r))
            .collect::<Result<_, _>>()?;
        let body = Self {
            version,
            chain_id_prefix,
            reporter,
            epoch_id,
            seq,
            timestamp_ms,
            schedule_version,
            self_metrics,
            edges,
        };
        body.validate()?;
        Ok(body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopologySignerAuth {
    /// RFC variant 0. Phase 1 supports the fixed-width K1, R1 and ED signature formats.
    ProducerBlockKey { signatures: Vec<WireSignature> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireSignedTopologyReport {
    pub ttl: u8,
    pub body: TopologyReportBody,
    pub auth: TopologySignerAuth,
}

fn invalid(reason: &'static str) -> CodecError {
    CodecError::InvalidValue { reason }
}

fn supported(sig: &WireSignature) -> bool {
    matches!(
        sig,
        WireSignature::K1(_) | WireSignature::R1(_) | WireSignature::Ed(_)
    )
}

impl FcEncode for WireSignedTopologyReport {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        self.validate_envelope()?;
        w.write_u8(self.ttl);
        self.body.fc_encode(w)?;
        let TopologySignerAuth::ProducerBlockKey { signatures } = &self.auth;
        w.write_u8(0);
        signatures.fc_encode(w)
    }
}

impl FcDecode for WireSignedTopologyReport {
    fn fc_decode(r: &mut FcReader<'_>) -> Result<Self, CodecError> {
        if r.remaining() >= MAX_TOPOLOGY_REPORT_BYTES {
            return Err(invalid("topology frame exceeds 4 KiB"));
        }
        let ttl = r.read_u8()?;
        if ttl > MAX_TOPOLOGY_TTL {
            return Err(invalid("topology report TTL exceeds limit"));
        }
        let body = TopologyReportBody::fc_decode(r)?;
        if r.read_u8()? != 0 {
            return Err(invalid("unsupported topology signer auth"));
        }
        let n = usize::from(r.read_u8()?);
        if !(1..=MAX_SIGNATURES).contains(&n) {
            return Err(invalid("invalid topology signature count"));
        }
        let mut signatures = Vec::with_capacity(n);
        for _ in 0..n {
            signatures.push(match r.read_u8()? {
                0 => WireSignature::K1(r.read_exact_array()?),
                1 => WireSignature::R1(r.read_exact_array()?),
                4 => WireSignature::Ed(r.read_exact_array()?),
                _ => return Err(invalid("unsupported topology signature type")),
            });
        }
        if r.remaining() != 0 {
            return Err(CodecError::TrailingBytes {
                kind: "topology report",
                remaining: r.remaining(),
            });
        }
        Ok(Self {
            ttl,
            body,
            auth: TopologySignerAuth::ProducerBlockKey { signatures },
        })
    }
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error(transparent)]
    Encoding(#[from] CodecError),
    #[error("topology report chain prefix mismatch")]
    Chain,
    #[error("topology report epoch or timestamp is stale or inconsistent")]
    Freshness,
    #[error("topology report references a different active schedule")]
    Schedule,
    #[error("topology reporter is not an active producer")]
    Reporter,
    #[error("topology signatures do not satisfy the reporter's active authority")]
    Authority,
}

impl WireSignedTopologyReport {
    fn validate_envelope(&self) -> Result<(), CodecError> {
        if self.ttl > MAX_TOPOLOGY_TTL {
            return Err(invalid("topology report TTL exceeds limit"));
        }
        let TopologySignerAuth::ProducerBlockKey { signatures } = &self.auth;
        // Even 64 edges and eight 97-byte ED signatures fit within the 4 KiB frame.
        if !(1..=MAX_SIGNATURES).contains(&signatures.len()) || !signatures.iter().all(supported) {
            return Err(invalid("invalid topology signature count or type"));
        }
        Ok(())
    }

    /// Authenticates the reporter against the active schedule. The caller enforces
    /// its per-reporter sequence and replay window before accepting or relaying.
    pub fn verify(
        &self,
        chain_id: &Checksum256,
        active: &ProducerAuthoritySchedule,
        now_ms: u64,
        epoch_ms: u64,
    ) -> Result<(), ReportError> {
        self.validate_envelope()?;
        let body = &self.body;
        body.validate()?;
        if body.chain_id_prefix != chain_id.as_bytes()[..8] {
            return Err(ReportError::Chain);
        }
        if epoch_ms == 0
            || body.epoch_id != body.timestamp_ms / epoch_ms
            || body.epoch_id.abs_diff(now_ms / epoch_ms) > 1
            || body.timestamp_ms.abs_diff(now_ms) > epoch_ms.saturating_mul(2)
        {
            return Err(ReportError::Freshness);
        }
        if body.schedule_version != active.version {
            return Err(ReportError::Schedule);
        }
        let reporter = active
            .producers
            .iter()
            .find(|p| p.producer_name == body.reporter)
            .ok_or(ReportError::Reporter)?;
        let BlockSigningAuthority::V0(authority) = &reporter.authority;
        let TopologySignerAuth::ProducerBlockKey { signatures } = &self.auth;
        if authority.threshold == 0 || signatures.len() > authority.keys.len() {
            return Err(ReportError::Authority);
        }
        let digest = body.signing_digest(chain_id)?;
        let mut distinct = BTreeSet::new();
        let mut weight = 0u32;
        for sig in signatures {
            let key = match sig {
                WireSignature::K1(sig) => {
                    recover_k1(&digest, sig, CanonicalCheckMode::EnforceCanonical)
                        .map(WirePublicKey::K1)
                }
                WireSignature::R1(sig) => recover_r1(&digest, sig).map(WirePublicKey::R1),
                WireSignature::Ed(sig) => recover_ed(&digest, sig).map(WirePublicKey::Ed),
                _ => return Err(ReportError::Authority),
            }
            .map_err(|_| ReportError::Authority)?;
            let entry = authority
                .keys
                .iter()
                .find(|kw| kw.key == key && kw.weight != 0)
                .ok_or(ReportError::Authority)?;
            if !distinct.insert(key) {
                return Err(ReportError::Authority);
            }
            weight += u32::from(entry.weight);
        }
        if weight < authority.threshold {
            return Err(ReportError::Authority);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::{PrivateKey, ed25519_public_key_from_seed, sign_ed_wire};
    use antelope_primitives::{BlockSigningAuthorityV0, KeyWeight, ProducerAuthority};

    const CHAIN: Checksum256 = Checksum256([0x42; 32]);
    const NOW: u64 = 360_000;
    const EPOCH: u64 = 120_000;

    fn body() -> TopologyReportBody {
        TopologyReportBody {
            version: 1,
            chain_id_prefix: [0x42; 8],
            reporter: Name(1),
            epoch_id: 3,
            seq: 7,
            timestamp_ms: NOW,
            schedule_version: 2,
            self_metrics: NodeSelfMetrics {
                apply_p50_us: 10,
                apply_p99_us: 20,
                apply_max_us: 30,
                vote_participation_bps: 1234,
                head_lag_blocks: 5,
                missed_slots_epoch: 6,
                active_peers: 7,
                peak_cpu_skew_x100: 8,
                reserved: 0,
            },
            edges: vec![PeerEdgeMetric {
                peer_producer: Name(2),
                rtt_p50_ms: 1,
                rtt_p95_ms: 2,
                jitter_ms: 3,
                loss_bps: 4,
                block_prop_p50_ms: 5,
                block_prop_p95_ms: 6,
                vote_latency_p50_ms: 7,
                flags_and_samples: 0x8008,
            }],
        }
    }

    fn signed(signatures: Vec<WireSignature>) -> WireSignedTopologyReport {
        WireSignedTopologyReport {
            ttl: 4,
            body: body(),
            auth: TopologySignerAuth::ProducerBlockKey { signatures },
        }
    }

    fn schedule(threshold: u32, keys: Vec<(WirePublicKey, u16)>) -> ProducerAuthoritySchedule {
        ProducerAuthoritySchedule {
            version: 2,
            producers: vec![ProducerAuthority {
                producer_name: Name(1),
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold,
                    keys: keys
                        .into_iter()
                        .map(|(key, weight)| KeyWeight { key, weight })
                        .collect(),
                }),
            }],
        }
    }

    #[test]
    fn canonical_body_and_domain_match_external_vector() {
        // Independent struct.pack('<B8sQQQQI') + '<IIIHHHHHH' + count + '<QHHHHHHHH'.
        assert_eq!(
            hex::encode(body().to_fc_bytes().unwrap()),
            concat!(
                "014242424242424242010000000000000003000000000000000700000000000000",
                "407e050000000000020000000a000000140000001e000000d204050006000700",
                "0800000001020000000000000001000200030004000500060007000880"
            )
        );
        assert_eq!(
            body().signing_digest(&CHAIN).unwrap().to_string(),
            "2120f19572269f87d192855ce1350f13dc26d635ac756544ca8ba55556fc8498"
        );
        let report = signed(vec![WireSignature::K1([0; 65])]);
        let bytes = report.to_fc_bytes().unwrap();
        assert_eq!(
            WireSignedTopologyReport::from_fc_bytes(&bytes).unwrap(),
            report
        );
        assert_eq!(report.body.edges[0].sample_count(), 8);
        assert!(report.body.edges[0].is_direct());
    }

    #[test]
    fn threshold_requires_unique_authorized_signers_and_authenticates_the_entire_body() {
        let digest = body().signing_digest(&CHAIN).unwrap();
        let k1 = PrivateKey::from_k1_bytes([0x11; 32]).unwrap();
        let r1 = PrivateKey::from_r1_bytes([0x22; 32]).unwrap();
        let other = PrivateKey::from_k1_bytes([0x33; 32]).unwrap();
        let ksig = k1.sign_digest(&digest).unwrap();
        let rsig = r1.sign_digest(&digest).unwrap();
        let active = schedule(3, vec![(k1.public_key(), 2), (r1.public_key(), 1)]);
        let mut report = signed(vec![ksig.clone(), rsig.clone()]);
        report.verify(&CHAIN, &active, NOW, EPOCH).unwrap();
        report.ttl = 1; // relay metadata is outside the signing domain
        report.verify(&CHAIN, &active, NOW, EPOCH).unwrap();
        for signatures in [
            vec![ksig.clone()],
            vec![ksig.clone(), ksig.clone()],
            vec![ksig.clone(), other.sign_digest(&digest).unwrap()],
        ] {
            assert!(matches!(
                signed(signatures).verify(&CHAIN, &active, NOW, EPOCH),
                Err(ReportError::Authority)
            ));
        }
        // Two chains with identical routing prefix still require different signatures.
        let mut foreign = CHAIN;
        foreign.0[31] ^= 1;
        assert!(matches!(
            report.verify(&foreign, &active, NOW, EPOCH),
            Err(ReportError::Authority)
        ));
        report.body.edges[0].rtt_p50_ms += 1;
        assert!(matches!(
            report.verify(&CHAIN, &active, NOW, EPOCH),
            Err(ReportError::Authority)
        ));
    }

    #[test]
    fn freshness_membership_and_schedule_are_enforced() {
        let seed = [0x24; 32];
        let active = schedule(
            1,
            vec![(WirePublicKey::Ed(ed25519_public_key_from_seed(&seed)), 1)],
        );
        let sig = sign_ed_wire(&seed, &body().signing_digest(&CHAIN).unwrap());
        let mut report = signed(vec![WireSignature::Ed(sig)]);
        report.verify(&CHAIN, &active, NOW + EPOCH, EPOCH).unwrap();
        for now in [NOW - 2 * EPOCH, NOW + 2 * EPOCH, u64::MAX] {
            assert!(matches!(
                report.verify(&CHAIN, &active, now, EPOCH),
                Err(ReportError::Freshness)
            ));
        }
        assert!(matches!(
            report.verify(&CHAIN, &active, NOW, 0),
            Err(ReportError::Freshness)
        ));
        report.body.epoch_id -= 1;
        assert!(matches!(
            report.verify(&CHAIN, &active, NOW, EPOCH),
            Err(ReportError::Freshness)
        ));
        report.body.epoch_id += 1;
        report.body.schedule_version += 1;
        assert!(matches!(
            report.verify(&CHAIN, &active, NOW, EPOCH),
            Err(ReportError::Schedule)
        ));
        report.body.schedule_version -= 1;
        report.body.reporter = Name(3);
        assert!(matches!(
            report.verify(&CHAIN, &active, NOW, EPOCH),
            Err(ReportError::Reporter)
        ));
    }

    #[test]
    fn missing_self_metrics_preserve_unknowns_and_direct_loss_stays_bounded() {
        let mut b = body();
        b.self_metrics = NodeSelfMetrics::default();
        let d = TopologyReportBody::from_fc_bytes(&b.to_fc_bytes().unwrap()).unwrap();
        assert_eq!(d.self_metrics.apply_p50_us, u32::MAX);
        assert_eq!(d.self_metrics.active_peers, u16::MAX);
        assert_eq!(d.self_metrics.vote_participation_bps, u16::MAX);
        assert_eq!(d.self_metrics.reserved, 0);
        for measured in [0, 10_000] {
            b.edges[0].loss_bps = measured;
            assert!(b.to_fc_bytes().is_ok());
        }
        for unsupported in [10_001, u16::MAX] {
            b.edges[0].loss_bps = unsupported;
            assert!(b.to_fc_bytes().is_err());
        }
    }

    #[test]
    fn wire_rejects_noncanonical_unbounded_and_unsupported_payloads() {
        let report = signed(vec![WireSignature::K1([1; 65])]);
        let bytes = report.to_fc_bytes().unwrap();
        let count_offset = 1 + 69;
        let auth_offset = 1 + report.body.to_fc_bytes().unwrap().len();
        let rejects = |b: &[u8]| assert!(WireSignedTopologyReport::from_fc_bytes(b).is_err());
        for (offset, value) in [
            (0, 9),
            (1, 2),
            (count_offset, 65),
            (auth_offset, 1),
            (auth_offset, 2),
            (auth_offset + 1, 9),
            (auth_offset + 1, 0),
            (auth_offset + 2, 2),
        ] {
            let mut bad = bytes.clone();
            bad[offset] = value;
            rejects(&bad);
        }
        // Overlong FC varints are forbidden for each vector length and enum discriminant.
        for offset in [count_offset, auth_offset, auth_offset + 1, auth_offset + 2] {
            let mut bad = bytes.clone();
            bad[offset] |= 0x80;
            bad.insert(offset + 1, 0);
            rejects(&bad);
        }
        let mut bad = bytes.clone();
        bad.push(0);
        rejects(&bad);
        rejects(&bytes[..bytes.len() - 1]);
        rejects(&vec![0; MAX_TOPOLOGY_REPORT_BYTES]);

        let mut duplicate = bytes;
        let start = count_offset + 1;
        duplicate[count_offset] = 2;
        duplicate.splice(
            auth_offset..auth_offset,
            duplicate[start..auth_offset].to_vec(),
        );
        rejects(&duplicate);
        let mut descending = duplicate;
        descending[start] = 4; // targets now descend from 4 to 2
        rejects(&descending);
        let mut self_edge = report;
        self_edge.body.edges[0].peer_producer = self_edge.body.reporter;
        assert!(self_edge.to_fc_bytes().is_err());
    }
}

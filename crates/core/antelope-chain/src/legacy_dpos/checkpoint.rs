//! Spring `snapshot_block_state_data_v8 { bs_l: Some(legacy_v3), bs: None }`.
//! A snapshot is a trust anchor, not a proof of the prior election or execution history.

use std::collections::BTreeMap;

use antelope_crypto::sha256;
use antelope_primitives::{
    BlockSigningAuthority, FcDecode, FcEncode, FcReader, FcWriter, SignedBlockHeader, WireSignature,
};

use super::{
    Arc, BTreeSet, BlockHeader, Checksum256, CodecError, LegacyDposConfirmations, LegacyDposError,
    LegacyDposState, LegacyProducerKey, LegacyProducerSchedule, Name, ProducerAuthoritySchedule,
    ProtocolFeature, SignedBlock, TimingSpec,
    confirmations::{MAX_LEGACY_PRODUCERS, MAX_TRACKED_CONFIRMATIONS},
    schedule, signing,
};
use LegacyDposError::Checkpoint;

fn read_votes(
    reader: &mut FcReader<'_>,
    height: u32,
) -> Result<BTreeMap<Name, u32>, LegacyDposError> {
    let n = reader.read_varuint32()? as usize;
    // On promotion the signing producer may have just left the active schedule.
    if n > MAX_LEGACY_PRODUCERS + 1 {
        return Err(Checkpoint("too many producer votes"));
    }
    let mut votes = BTreeMap::new();
    for _ in 0..n {
        let name = Name::fc_decode(reader)?;
        let vote = u32::fc_decode(reader)?;
        if vote > height
            || votes
                .last_key_value()
                .is_some_and(|(&prev, _)| name <= prev)
        {
            return Err(Checkpoint("invalid producer vote"));
        }
        votes.insert(name, vote);
    }
    Ok(votes)
}

// A pending announcement may predate WTMSIG even when the checkpoint is newer.
fn matches_pending_hash(
    schedule: &ProducerAuthoritySchedule,
    hash: Checksum256,
    wtmsig: bool,
) -> Result<bool, CodecError> {
    if wtmsig && sha256(&schedule.to_fc_bytes()?) == hash {
        return Ok(true);
    }
    let mut producers = Vec::with_capacity(schedule.producers.len());
    for producer in &schedule.producers {
        let BlockSigningAuthority::V0(auth) = &producer.authority;
        let [entry] = auth.keys.as_slice() else {
            return Ok(false);
        };
        if auth.threshold != 1 || entry.weight != 1 {
            return Ok(false);
        }
        producers.push(LegacyProducerKey {
            producer_name: producer.producer_name,
            block_signing_key: entry.key.clone(),
        });
    }
    Ok(sha256(
        &LegacyProducerSchedule {
            version: schedule.version,
            producers,
        }
        .to_fc_bytes()?,
    ) == hash)
}

impl LegacyDposState {
    pub(super) fn decode_checkpoint(
        bytes: &[u8],
        timing: TimingSpec,
    ) -> Result<(Self, BlockHeader), LegacyDposError> {
        timing.validate()?;
        let mut r = FcReader::new(bytes);
        if !r.read_bool()? {
            return Err(Checkpoint("missing legacy header"));
        }
        let height = u32::fc_decode(&mut r)?;
        let proposed = u32::fc_decode(&mut r)?;
        let lib = u32::fc_decode(&mut r)?;
        if height < 2 || lib > proposed || proposed > height {
            return Err(Checkpoint("invalid DPoS heights"));
        }
        let active = ProducerAuthoritySchedule::fc_decode(&mut r)?;
        schedule::validate_producers(&active.producers)?;
        if active.producers.is_empty() {
            return Err(Checkpoint("empty active schedule"));
        }
        let blockroot_nodes = r.read_vec_bounded::<Checksum256>(33)?;
        let count = u64::fc_decode(&mut r)?;
        if count != u64::from(height - 1) {
            return Err(Checkpoint("inconsistent blockroot leaf count"));
        }
        let root = signing::checked_root(count, &blockroot_nodes)?;
        let produced = read_votes(&mut r, height)?;
        let implied = read_votes(&mut r, proposed)?;
        let authority = BlockSigningAuthority::fc_decode(&mut r)?;
        let confirms = r.read_bytes()?;
        if confirms.len() != ((height - proposed) as usize).min(MAX_TRACKED_CONFIRMATIONS)
            || confirms
                .iter()
                .any(|&v| v == 0 || usize::from(v) > MAX_LEGACY_PRODUCERS * 2 / 3 + 1)
            || implied.len() != active.producers.len()
            || active.producers.iter().any(|p| {
                !produced.contains_key(&p.producer_name) || !implied.contains_key(&p.producer_name)
            })
        {
            return Err(Checkpoint("invalid DPoS confirmation history"));
        }
        let id = Checksum256::fc_decode(&mut r)?;
        let signed = SignedBlockHeader::fc_decode(&mut r)?;
        let header = signed.header;
        if header.block_num() != height
            || header.block_id()? != id
            || header.is_proper_svnn_block()
            || !header.is_legacy_block()
            || produced.get(&header.producer) != Some(&height)
        {
            return Err(Checkpoint("invalid legacy header or block ID"));
        }
        let pending_height = u32::fc_decode(&mut r)?;
        let pending_hash = Checksum256::fc_decode(&mut r)?;
        let pending = ProducerAuthoritySchedule::fc_decode(&mut r)?;
        let pending_version = pending.version;
        schedule::validate_producers(&pending.producers)?;
        let digests = Option::<Vec<Checksum256>>::fc_decode(&mut r)?
            .ok_or(Checkpoint("missing feature set"))?;
        let n = digests.len();
        let activated: BTreeSet<_> = digests.into_iter().collect();
        let additional = Vec::<WireSignature>::fc_decode(&mut r)?;
        if r.read_bool()? || r.remaining() != 0 || activated.len() != n {
            return Err(Checkpoint(
                "dual state, trailing bytes or duplicate feature",
            ));
        }
        let wtmsig = activated.contains(&ProtocolFeature::WtmsigBlockSignatures.default_digest());
        if pending_height > height
            || (!pending.producers.is_empty()
                && (pending_height <= lib
                    || pending_version != active.version.wrapping_add(1)
                    || !matches_pending_hash(&pending, pending_hash, wtmsig)?))
        {
            return Err(Checkpoint("inconsistent pending producer schedule"));
        }
        let state = Self {
            id,
            timestamp: header.timestamp,
            timing,
            active: Arc::new(active),
            pending: (!pending.producers.is_empty()).then(|| Arc::new(pending)),
            pending_version,
            pending_height,
            pending_hash,
            blockroot_nodes,
            confirmations: LegacyDposConfirmations {
                confirm_count: confirms.to_vec(),
                dpos_proposed_irreversible_blocknum: proposed,
                dpos_irreversible_blocknum: lib,
                producer_to_last_produced: produced,
                producer_to_last_implied_irb: implied,
            },
            activated: Arc::new(activated),
        };
        // The promotion block is signed under the outgoing schedule. Spring saves that
        // authority separately because it is not recoverable from the new schedule.
        if header.schedule_version == state.active.version {
            let producer = state.scheduled_producer(header.timestamp);
            if producer.producer_name != header.producer || producer.authority != authority {
                return Err(Checkpoint("wrong scheduled authority"));
            }
        } else if header.schedule_version.wrapping_add(1) != state.active.version
            || state.pending.is_some()
            || pending_height > lib
            || !matches_pending_hash(&state.active, pending_hash, wtmsig)?
        {
            return Err(Checkpoint("invalid promotion"));
        }
        let BlockSigningAuthority::V0(auth) = &authority;
        if auth.threshold == 0 {
            return Err(Checkpoint("empty signing threshold"));
        }
        signing::verify_signatures(
            &signing::signing_digest(&header.digest()?, &root, &pending_hash),
            &authority,
            &signed.producer_signature,
            &additional,
            wtmsig,
        )?;
        Ok((state, header))
    }

    /// Encode only after authenticating the entire block, including the optional
    /// additional-signatures extension (whose payload is exactly the FC vector).
    pub(super) fn encode_checkpoint(
        &self,
        block: &SignedBlock,
        authority: &BlockSigningAuthority,
    ) -> Result<Vec<u8>, CodecError> {
        let mut w = FcWriter::new();
        w.write_bool(true);
        w.write_u32(self.block_num());
        w.write_u32(self.proposed_irreversible_block_num());
        w.write_u32(self.last_irreversible_block_num());
        self.active.fc_encode(&mut w)?;
        self.blockroot_nodes.fc_encode(&mut w)?;
        w.write_u64(u64::from(self.block_num() - 1));
        for votes in [
            &self.confirmations.producer_to_last_produced,
            &self.confirmations.producer_to_last_implied_irb,
        ] {
            w.write_varuint32(votes.len() as u32);
            for (&name, &height) in votes {
                name.fc_encode(&mut w)?;
                w.write_u32(height);
            }
        }
        authority.fc_encode(&mut w)?;
        w.write_bytes(&self.confirmations.confirm_count)?;
        self.id.fc_encode(&mut w)?;
        block.signed_header.fc_encode(&mut w)?;
        w.write_u32(self.pending_height);
        self.pending_hash.fc_encode(&mut w)?;
        if let Some(schedule) = &self.pending {
            schedule.fc_encode(&mut w)?;
        } else {
            w.write_u32(self.pending_version);
            w.write_varuint32(0);
        }
        w.write_bool(true);
        w.write_varuint32(self.activated.len() as u32);
        for digest in self.activated.iter() {
            digest.fc_encode(&mut w)?;
        }
        if let Some(extension) = block.block_extensions.first() {
            w.write_raw(&extension.data);
        } else {
            w.write_varuint32(0);
        }
        w.write_bool(false);
        Ok(w.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FeatureSet, legacy_dpos::LegacyExecutionContext};

    // EOS Nation snapshot-2026-12-11-23-waxtest-v8-0442192036.bin.zst, section 2;
    // successor from WAX Sweden's get_raw_block at height 442192037.
    const RAW: &[u8] = include_bytes!("../../tests/fixtures/waxtest_442192036_block_state.fc");

    #[test]
    fn authenticates_real_legacy_snapshot_successor_and_rejects_wrong_signer() {
        let (state, _) =
            LegacyDposState::decode_checkpoint(RAW, TimingSpec::ANTELOPE_500MS).unwrap();
        assert_eq!(state.last_irreversible_block_num(), 442191892);
        let block = SignedBlock::from_fc_bytes_exact(
            include_bytes!("../../tests/fixtures/waxtest_442192037.fc"),
            "WAX successor",
        )
        .unwrap();
        let execution = LegacyExecutionContext {
            proposed_schedule: None,
            preactivated_features: &[],
        };
        let features = FeatureSet::empty();
        let mut forged = block.clone();
        forged.signed_header.header.action_mroot = Checksum256::ZERO;
        assert!(matches!(
            state.apply_block(&forged, &features, execution),
            Err(LegacyDposError::Signing(_))
        ));
        let next = state.apply_block(&block, &features, execution).unwrap();
        assert_eq!(
            next.block_id().to_string(),
            "1a5b50a56a3fd046aa60ec3aedf41465dcd914ecb25c6fd8cf8b1f965b6f8bb4"
        );
    }

    #[test]
    fn rejects_nonlegacy_and_inconsistent_checkpoints() {
        // Optional tags, DPoS LIB, a non-root frontier node, head ID and signature.
        for offset in [0, 9, 520, 1364, 1514, RAW.len() - 1] {
            let mut corrupt = RAW.to_vec();
            corrupt[offset] ^= if offset == 9 { 0xff } else { 1 };
            assert!(
                LegacyDposState::decode_checkpoint(&corrupt, TimingSpec::ANTELOPE_500MS).is_err(),
                "offset {offset}"
            );
        }
    }
}

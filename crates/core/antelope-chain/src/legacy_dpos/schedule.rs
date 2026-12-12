//! Producer schedules and extensions carried by pre-Savanna block headers.
//!
//! Spring `block_header_state_legacy::_finish_next` hashes the announced schedule
//! in the encoding selected by its parent block's WTMSIG activation state.

use std::collections::BTreeSet;

use super::confirmations::MAX_LEGACY_PRODUCERS;
use antelope_crypto::sha256;
use antelope_primitives::{
    AdditionalBlockSignaturesExtension, BlockHeader, BlockSigningAuthority,
    BlockSigningAuthorityV0, Checksum256, CodecError, Extension, FcDecode, FcEncode,
    FinalityExtension, HeaderExtension, KeyWeight, LegacyProducerSchedule, Name, ProducerAuthority,
    ProducerAuthoritySchedule, WireSignature,
};

/// Invalid legacy schedule, extension, or unsupported transition.
#[derive(Debug, thiserror::Error)]
pub enum ScheduleError {
    /// A typed extension or schedule could not be decoded or encoded.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// The block names a different active schedule than its parent.
    #[error("header schedule version {actual}, expected {expected}")]
    ActiveVersion {
        /// Schedule version in the header.
        actual: u32,
        /// Parent's active schedule version.
        expected: u32,
    },
    /// An announced schedule does not follow the active version.
    #[error("proposed schedule version {actual}, expected {expected}")]
    ProposedVersion {
        /// Announced version.
        actual: u32,
        /// Next version.
        expected: u32,
    },
    /// Schedule and signature wire forms must match WTMSIG in the parent.
    #[error("{0}")]
    FeatureGate(&'static str),
    /// Savanna transition claims need the transition verifier.
    #[error("Savanna finality header extension is unsupported in legacy DPoS replay")]
    UnsupportedTransition,
    /// This signed-block extension does not belong to a legacy block.
    #[error("unsupported legacy signed-block extension {0}")]
    UnsupportedBlockExtension(u16),
    /// Only one additional-signatures extension is allowed.
    #[error("duplicate additional block signatures extension")]
    DuplicateSignaturesExtension,
    /// The legacy chain configuration permits at most 125 producers.
    #[error("legacy schedule contains {0} producers, maximum is {MAX_LEGACY_PRODUCERS}")]
    TooManyProducers(usize),
    /// A producer name is repeated.
    #[error("duplicate producer {0} in schedule")]
    DuplicateProducer(Name),
    /// A key was repeated within one producer's authority.
    #[error("duplicate signing key for producer {0}")]
    DuplicateKey(Name),
    /// Producer authorities require a positive threshold reachable by distinct keys.
    #[error("producer {0} has a zero or unsatisfiable signing threshold")]
    InvalidThreshold(Name),
}

pub(super) struct ParsedLegacyHeader {
    pub(super) schedule: Option<(ProducerAuthoritySchedule, Checksum256)>,
    pub(super) activations: Vec<Checksum256>,
}

// Structural checks from Spring privileged.cpp::set_proposed_producers_common.
// The account and activated key-type checks depend on execution state.
pub(super) fn validate_producers(producers: &[ProducerAuthority]) -> Result<(), ScheduleError> {
    if producers.len() > MAX_LEGACY_PRODUCERS {
        return Err(ScheduleError::TooManyProducers(producers.len()));
    }
    let mut names = BTreeSet::new();
    for producer in producers {
        let name = producer.producer_name;
        if !names.insert(name) {
            return Err(ScheduleError::DuplicateProducer(name));
        }
        let BlockSigningAuthority::V0(authority) = &producer.authority;
        let mut keys = BTreeSet::new();
        let mut total_weight = 0_u32;
        for entry in &authority.keys {
            if !keys.insert(&entry.key) {
                return Err(ScheduleError::DuplicateKey(name));
            }
            total_weight = total_weight.saturating_add(u32::from(entry.weight));
        }
        if authority.threshold == 0 || total_weight < authority.threshold {
            return Err(ScheduleError::InvalidThreshold(name));
        }
    }
    Ok(())
}

/// Convert Spring's pre-WTMSIG single-key entries, retaining the original wire digest.
pub(super) fn normalize_legacy(
    schedule: &LegacyProducerSchedule,
) -> Result<(ProducerAuthoritySchedule, Checksum256), ScheduleError> {
    let normalized = ProducerAuthoritySchedule {
        version: schedule.version,
        producers: schedule
            .producers
            .iter()
            .map(|producer| ProducerAuthority {
                producer_name: producer.producer_name,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: producer.block_signing_key.clone(),
                        weight: 1,
                    }],
                }),
            })
            .collect(),
    };
    // An empty announcement could be proposed before DISALLOW_EMPTY_PRODUCER_SCHEDULE.
    // Spring checks that feature when proposing, not again when reading the header.
    validate_producers(&normalized.producers)?;
    Ok((normalized, sha256(&schedule.to_fc_bytes()?)))
}

pub(super) fn parse_header(
    header: &BlockHeader,
    active_version: u32,
    wtmsig: bool,
) -> Result<ParsedLegacyHeader, ScheduleError> {
    if header.contains_header_extension(FinalityExtension::EXTENSION_ID) {
        return Err(ScheduleError::UnsupportedTransition);
    }
    parse_transition_header(header, active_version, wtmsig)
}

pub(super) fn parse_transition_header(
    header: &BlockHeader,
    active_version: u32,
    wtmsig: bool,
) -> Result<ParsedLegacyHeader, ScheduleError> {
    if header.schedule_version != active_version {
        return Err(ScheduleError::ActiveVersion {
            actual: header.schedule_version,
            expected: active_version,
        });
    }
    let mut schedule = match &header.new_producers {
        Some(_) if wtmsig => {
            return Err(ScheduleError::FeatureGate(
                "legacy new_producers after WTMSIG activation",
            ));
        }
        Some(legacy) => Some(normalize_legacy(legacy)?),
        None => None,
    };
    let mut activations = Vec::new();
    for extension in header.validate_and_extract_header_extensions()? {
        match extension {
            HeaderExtension::ProducerScheduleChange(change) => {
                if !wtmsig {
                    return Err(ScheduleError::FeatureGate(
                        "authority schedule extension before WTMSIG activation",
                    ));
                }
                validate_producers(&change.0.producers)?;
                let digest = sha256(&change.to_fc_bytes()?);
                schedule = Some((change.0, digest));
            }
            HeaderExtension::ProtocolFeatureActivation(features) => {
                activations = features.protocol_features
            }
            HeaderExtension::Finality(_) => {}
        }
    }
    if let Some((proposed, _)) = &schedule {
        let expected = active_version.wrapping_add(1);
        if proposed.version != expected {
            return Err(ScheduleError::ProposedVersion {
                actual: proposed.version,
                expected,
            });
        }
    }
    Ok(ParsedLegacyHeader {
        schedule,
        activations,
    })
}

pub(super) fn additional_signatures(
    extensions: &[Extension],
    wtmsig: bool,
) -> Result<Vec<WireSignature>, ScheduleError> {
    let mut signatures = None;
    for extension in extensions {
        if extension.kind != AdditionalBlockSignaturesExtension::EXTENSION_ID {
            return Err(ScheduleError::UnsupportedBlockExtension(extension.kind));
        }
        if !wtmsig {
            return Err(ScheduleError::FeatureGate(
                "additional block signatures before WTMSIG activation",
            ));
        }
        if signatures.is_some() {
            return Err(ScheduleError::DuplicateSignaturesExtension);
        }
        // Spring's reflector rejects empty vectors and repeated signatures.
        // The validated payload becomes an inline FC vector in the checkpoint. A
        // prefix decode would let a suffix overwrite the following Savanna tag.
        signatures = Some(
            AdditionalBlockSignaturesExtension::from_fc_bytes_exact(
                &extension.data,
                "additional block signatures",
            )?
            .signatures,
        );
    }
    Ok(signatures.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{
        LegacyProducerKey, ProducerScheduleChangeExtension, ProtocolFeatureActivation,
        WirePublicKey,
    };

    fn legacy() -> LegacyProducerSchedule {
        LegacyProducerSchedule {
            version: 1,
            producers: vec![LegacyProducerKey {
                producer_name: Name::from_raw(7),
                block_signing_key: WirePublicKey::K1([2; 33]),
            }],
        }
    }

    fn announce(schedule: ProducerAuthoritySchedule) -> Extension {
        HeaderExtension::ProducerScheduleChange(ProducerScheduleChangeExtension(schedule))
            .to_extension()
            .unwrap()
    }

    #[test]
    fn digest_uses_announced_wire_format_before_normalization() {
        let (authority, legacy_hash) = normalize_legacy(&legacy()).unwrap();
        let legacy_header = BlockHeader {
            new_producers: Some(legacy()),
            ..Default::default()
        };
        assert_eq!(
            parse_header(&legacy_header, 0, false).unwrap().schedule,
            Some((authority.clone(), legacy_hash))
        );
        // Independent FC preimages: version(1), count(1), name(7), then K1 directly,
        // or authority variant(0), threshold(1), count(1), K1, weight(1).
        assert_eq!(
            hex::encode(legacy_hash.0),
            "2e91827a5f306acfb19a4de873d5e5962e693c47d1ed7434fbd6869b0985cea2"
        );
        let mut change = announce(authority.clone());
        change.data.push(0xab); // Spring fc::raw::unpack ignores extension padding.
        let header = BlockHeader {
            header_extensions: vec![change],
            ..Default::default()
        };
        let (schedule, hash) = parse_header(&header, 0, true).unwrap().schedule.unwrap();
        assert_eq!(schedule, authority);
        assert_eq!(
            hex::encode(hash.0),
            "e637c378e99424ad33aac099f1e8cfbc740ac0fab0b58936a7b4724f7da992a9"
        );
    }

    #[test]
    fn parent_gate_versions_and_header_extension_order() {
        let (authority, _) = normalize_legacy(&legacy()).unwrap();
        let change = announce(authority);
        let feature = HeaderExtension::ProtocolFeatureActivation(ProtocolFeatureActivation {
            protocol_features: vec![Checksum256([0x55; 32])],
        })
        .to_extension()
        .unwrap();
        let mut header = BlockHeader {
            new_producers: Some(legacy()),
            ..Default::default()
        };
        assert!(matches!(
            parse_header(&header, 0, true),
            Err(ScheduleError::FeatureGate(_))
        ));
        header.header_extensions = vec![change.clone()];
        assert!(parse_header(&header, 0, false).is_err());
        header.new_producers = None;
        assert!(matches!(
            parse_header(&header, 0, false),
            Err(ScheduleError::FeatureGate(_))
        ));
        assert!(matches!(
            parse_header(&header, 3, true),
            Err(ScheduleError::ActiveVersion { .. })
        ));
        header.schedule_version = 4;
        assert!(matches!(
            parse_header(&header, 4, true),
            Err(ScheduleError::ProposedVersion {
                actual: 1,
                expected: 5
            })
        ));
        header.schedule_version = 0;
        header.header_extensions = vec![feature.clone(), change.clone()];
        assert_eq!(
            parse_header(&header, 0, true).unwrap().activations,
            vec![Checksum256([0x55; 32])]
        );
        for extensions in [
            vec![change.clone(), feature],
            vec![change.clone(), change],
            vec![Extension {
                kind: 55,
                data: vec![],
            }],
        ] {
            header.header_extensions = extensions;
            assert!(matches!(
                parse_header(&header, 0, true),
                Err(ScheduleError::Codec(_))
            ));
        }
        header.header_extensions = vec![Extension {
            kind: 2,
            data: vec![],
        }];
        assert!(matches!(
            parse_header(&header, 0, true),
            Err(ScheduleError::UnsupportedTransition)
        ));
    }

    #[test]
    fn an_empty_pending_announcement_still_has_a_digest() {
        let proposal = LegacyProducerSchedule {
            version: 1,
            producers: vec![],
        };
        let header = BlockHeader {
            new_producers: Some(proposal),
            ..Default::default()
        };
        let (empty, hash) = parse_header(&header, 0, false).unwrap().schedule.unwrap();
        assert_eq!(hash, sha256(&[1, 0, 0, 0, 0]));
        let header = BlockHeader {
            header_extensions: vec![announce(empty.clone())],
            ..Default::default()
        };
        assert_eq!(
            parse_header(&header, 0, true).unwrap().schedule,
            Some((empty, hash))
        );
    }

    #[test]
    fn producer_order_and_authority_shape() {
        let (mut schedule, _) = normalize_legacy(&legacy()).unwrap();
        let mut second = schedule.producers[0].clone();
        second.producer_name = Name::from_raw(3);
        schedule.producers.push(second);
        // Producer order is signed, need not be sorted, and producers may share a key.
        assert!(validate_producers(&schedule.producers).is_ok());
        schedule.producers[1].producer_name = schedule.producers[0].producer_name;
        assert!(matches!(
            validate_producers(&schedule.producers),
            Err(ScheduleError::DuplicateProducer(_))
        ));
        schedule.producers.pop();
        let BlockSigningAuthority::V0(auth) = &mut schedule.producers[0].authority;
        auth.keys.push(auth.keys[0].clone());
        assert!(matches!(
            validate_producers(&schedule.producers),
            Err(ScheduleError::DuplicateKey(_))
        ));
        let BlockSigningAuthority::V0(auth) = &mut schedule.producers[0].authority;
        auth.keys.pop();
        auth.threshold = 2;
        assert!(matches!(
            validate_producers(&schedule.producers),
            Err(ScheduleError::InvalidThreshold(_))
        ));
    }

    #[test]
    fn additional_signature_extension_requires_parent_activation_and_unique_entries() {
        let signature = WireSignature::K1([0x42; 65]);
        let ext = |signatures: Vec<WireSignature>| Extension {
            kind: AdditionalBlockSignaturesExtension::EXTENSION_ID,
            data: signatures.to_fc_bytes().unwrap(),
        };
        let sigs = ext(vec![signature.clone()]);
        assert_eq!(
            additional_signatures(&[], false).unwrap(),
            Vec::<WireSignature>::new()
        );
        assert_eq!(
            additional_signatures(std::slice::from_ref(&sigs), true).unwrap(),
            vec![signature.clone()]
        );
        assert!(matches!(
            additional_signatures(std::slice::from_ref(&sigs), false),
            Err(ScheduleError::FeatureGate(_))
        ));
        assert!(matches!(
            additional_signatures(&[sigs.clone(), sigs], true),
            Err(ScheduleError::DuplicateSignaturesExtension)
        ));
        for malformed in [
            ext(vec![]),
            ext(vec![signature.clone(), signature]),
            Extension {
                kind: 2,
                data: vec![1],
            },
        ] {
            assert!(matches!(
                additional_signatures(&[malformed], true),
                Err(ScheduleError::Codec(_))
            ));
        }
        for kind in [0, 1, 3, 4, 99] {
            assert!(matches!(
                additional_signatures(&[Extension { kind, data: vec![] }], true),
                Err(ScheduleError::UnsupportedBlockExtension(_))
            ));
        }
    }
}

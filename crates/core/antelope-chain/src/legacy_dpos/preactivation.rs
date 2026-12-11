//! Match a block's activation extension against its parent's protocol state.

use std::collections::{BTreeMap, btree_map::Entry};

use antelope_primitives::Checksum256;
use thiserror::Error;

use crate::FeatureSet;

/// A block's activations do not match the preactivations due after executing its parent.
#[derive(Debug, PartialEq, Eq, Error)]
pub enum PreactivationError {
    /// The supplied parent protocol state lists the same preactivation more than once.
    #[error("duplicate preactivation in parent protocol state: {0}")]
    DuplicateParent(Checksum256),
    /// The block announces the same feature more than once.
    #[error("duplicate protocol feature activation in block: {0}")]
    DuplicateActivation(Checksum256),
    /// The feature requires preactivation and was absent from the parent queue.
    #[error("protocol feature requires prior preactivation: {0}")]
    NotPreactivated(Checksum256),
    /// A feature in the parent queue was omitted from the block.
    #[error("block omits preactivated protocol feature: {0}")]
    MissingActivation(Checksum256),
}

/// Apply Spring's start_block preactivation check (controller.cpp:3271–3323).
/// The parent queue comes from transaction execution on this fork. Recognition,
/// activation history and dependencies are checked separately by the caller.
pub(super) fn validate_preactivations(
    registry: &FeatureSet,
    parent_preactivated: &[Checksum256],
    header_activations: &[Checksum256],
) -> Result<(), PreactivationError> {
    let mut activated = BTreeMap::new();
    for &digest in parent_preactivated {
        if activated.insert(digest, false).is_some() {
            return Err(PreactivationError::DuplicateParent(digest));
        }
    }

    for &digest in header_activations {
        match activated.entry(digest) {
            Entry::Occupied(entry) if *entry.get() => {
                return Err(PreactivationError::DuplicateActivation(digest));
            }
            Entry::Occupied(mut entry) => {
                entry.insert(true);
            }
            Entry::Vacant(entry) => {
                if registry.requires_preactivation(&digest) {
                    return Err(PreactivationError::NotPreactivated(digest));
                }
                entry.insert(true);
            }
        }
    }

    if let Some((digest, _)) = activated.into_iter().find(|(_, seen)| !seen) {
        return Err(PreactivationError::MissingActivation(digest));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ProtocolFeature;

    #[test]
    fn bootstrap_feature_is_exempt_but_cannot_replace_a_due_activation() {
        let registry = FeatureSet::empty();
        let bootstrap = ProtocolFeature::PreactivateFeature.default_digest();
        let required = ProtocolFeature::WtmsigBlockSignatures.default_digest();
        assert_eq!(validate_preactivations(&registry, &[], &[]), Ok(()));
        assert_eq!(
            validate_preactivations(&registry, &[], &[bootstrap]),
            Ok(())
        );
        assert_eq!(
            validate_preactivations(&registry, &[required], &[bootstrap]),
            Err(PreactivationError::MissingActivation(required))
        );
        assert_eq!(
            validate_preactivations(&registry, &[], &[required]),
            Err(PreactivationError::NotPreactivated(required))
        );
    }

    #[test]
    fn every_due_feature_must_appear_regardless_of_parent_queue_order() {
        let mut registry = FeatureSet::empty();
        let custom = Checksum256([0xb7; 32]);
        registry.register_custom_feature_spec(custom, vec![], true, 0);
        let builtin = ProtocolFeature::WtmsigBlockSignatures.default_digest();
        let bootstrap = ProtocolFeature::PreactivateFeature.default_digest();

        assert_eq!(
            validate_preactivations(&registry, &[builtin, custom], &[custom, bootstrap, builtin]),
            Ok(())
        );
        assert_eq!(
            validate_preactivations(&registry, &[builtin], &[builtin, custom]),
            Err(PreactivationError::NotPreactivated(custom))
        );
        assert_eq!(
            validate_preactivations(&registry, &[builtin, custom], &[builtin]),
            Err(PreactivationError::MissingActivation(custom))
        );
        assert_eq!(
            validate_preactivations(&registry, &[builtin], &[]),
            Err(PreactivationError::MissingActivation(builtin))
        );
    }

    #[test]
    fn duplicate_activations_cannot_fill_the_queue_or_repeat_an_exemption() {
        let registry = FeatureSet::empty();
        let bootstrap = ProtocolFeature::PreactivateFeature.default_digest();
        let builtin = ProtocolFeature::WtmsigBlockSignatures.default_digest();
        assert_eq!(
            validate_preactivations(&registry, &[builtin, bootstrap], &[builtin, builtin]),
            Err(PreactivationError::DuplicateActivation(builtin))
        );
        assert_eq!(
            validate_preactivations(&registry, &[], &[bootstrap, bootstrap]),
            Err(PreactivationError::DuplicateActivation(bootstrap))
        );
        assert_eq!(
            validate_preactivations(&registry, &[builtin, builtin], &[builtin]),
            Err(PreactivationError::DuplicateParent(builtin))
        );
    }
}

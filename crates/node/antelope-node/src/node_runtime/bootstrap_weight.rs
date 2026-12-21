//! Retained bootstrap payloads, without serializing headers or flattening finality chains.

use super::*;
use antelope_finality::PersistentChain;
use antelope_primitives::BlockSigningAuthority;

// The enclosing record already includes the Vec handle. Spare slots retain storage, but only
// initialized elements own nested allocations.
fn vec_bytes<T>(items: &Vec<T>, nested: impl Fn(&T) -> usize) -> usize {
    let slots = items.capacity().saturating_mul(size_of::<T>());
    items
        .iter()
        .fold(slots, |bytes, item| bytes.saturating_add(nested(item)))
}

fn key_bytes(key: &WirePublicKey) -> usize {
    match key {
        WirePublicKey::K1(_)
        | WirePublicKey::R1(_)
        | WirePublicKey::Em(_)
        | WirePublicKey::Ed(_)
        | WirePublicKey::Tr(_) => 0,
        WirePublicKey::WebAuthn(key) => key.rpid.capacity(),
        WirePublicKey::MlDsa(key) => key.len(),
        WirePublicKey::Lms(key) => key.len(),
        WirePublicKey::MlDsa65(key) => key.len(),
        WirePublicKey::FnDsa512(key) => key.len(),
        WirePublicKey::FnDsa1024(key) => key.len(),
    }
}

fn header_bytes(header: &BlockHeader) -> usize {
    let extensions = vec_bytes(&header.header_extensions, |ext| ext.data.capacity());
    let legacy = header.new_producers.as_ref().map_or(0, |schedule| {
        vec_bytes(&schedule.producers, |producer| {
            key_bytes(&producer.block_signing_key)
        })
    });
    extensions.saturating_add(legacy)
}

fn proposer_bytes(policy: &ProposerPolicy) -> usize {
    vec_bytes(&policy.proposer_schedule.producers, |producer| {
        let BlockSigningAuthority::V0(authority) = &producer.authority;
        vec_bytes(&authority.keys, |entry| key_bytes(&entry.key))
    })
}

fn finalizer_bytes(policy: &FinalizerPolicy) -> usize {
    // BLS keys are inline in FinalizerAuthority.
    vec_bytes(&policy.finalizers, |entry| entry.description.capacity())
}

fn transition_bytes(transitions: &BootstrapPolicyTransitions) -> usize {
    let proposed = vec_bytes(&transitions.proposed_finalizer_policies, |(_, policy)| {
        finalizer_bytes(policy)
    });
    size_of::<BootstrapPolicyTransitions>()
        .saturating_add(proposed)
        .saturating_add(
            transitions
                .pending_finalizer_policy
                .as_ref()
                .map_or(0, |(_, policy)| finalizer_bytes(policy)),
        )
        .saturating_add(
            transitions
                .latest_qc_claim_block_active_finalizer_policy
                .as_ref()
                .map_or(0, finalizer_bytes),
        )
        .saturating_add(
            transitions
                .latest_proposed_proposer_policy
                .as_ref()
                .map_or(0, proposer_bytes),
        )
        .saturating_add(
            transitions
                .latest_pending_proposer_policy
                .as_ref()
                .map_or(0, proposer_bytes),
        )
}

fn chain_bytes<T>(chain: &PersistentChain<T>) -> usize {
    // Charge each logical live node, even when shared: value, two indices, two links and
    // two Arc counters. Exclude trimmed prefixes shared with earlier cores; PersistentChain
    // bounds those by compaction. Neither traversal nor allocation is needed here.
    chain.len().saturating_mul(size_of::<(T, [usize; 6])>())
}

fn shared_bytes<T>(
    value: &Arc<T>,
    previous: Option<&Arc<T>>,
    nested: impl FnOnce(&T) -> usize,
) -> usize {
    if previous.is_some_and(|prev| Arc::ptr_eq(value, prev)) {
        return 0;
    }
    // The Arc handle is inline in the record; its allocation includes two reference counters.
    size_of::<(T, [usize; 2])>().saturating_add(nested(value))
}

impl CompactBootstrapRecord {
    pub(super) fn own_bytes(&self) -> usize {
        size_of::<Self>()
            .saturating_add(header_bytes(&self.header))
            .saturating_add(chain_bytes(self.core.links()))
            .saturating_add(chain_bytes(self.core.refs()))
            .saturating_add(self.transitions.as_deref().map_or(0, transition_bytes))
    }

    /// Each interned allocation is charged only at the first record in its contiguous run.
    pub(super) fn shared_bytes(&self, previous: Option<&Self>) -> usize {
        let features = shared_bytes(
            &self.activated_protocol_features,
            previous.map(|prev| &prev.activated_protocol_features),
            |set| {
                // BTreeSet doesn't expose capacity. Allow one root and one node per five
                // keys, each with eleven checksum slots, twelve edges and metadata.
                let node = size_of::<([Checksum256; 11], [usize; 14])>();
                (1 + set.len() / 5).saturating_mul(node)
            },
        );
        let finalizers = shared_bytes(
            &self.active_finalizer_policy,
            previous.map(|prev| &prev.active_finalizer_policy),
            finalizer_bytes,
        );
        let proposers = shared_bytes(
            &self.active_proposer_policy,
            previous.map(|prev| &prev.active_proposer_policy),
            proposer_bytes,
        );
        features
            .saturating_add(finalizers)
            .saturating_add(proposers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::{
        BlockSigningAuthorityV0, Extension, KeyWeight, ProducerAuthority,
        WIRE_MLDSA65_PUBLIC_KEY_LEN,
    };

    fn record() -> CompactBootstrapRecord {
        CompactBootstrapRecord {
            block_id: Checksum256::ZERO,
            header: BlockHeader::default(),
            activated_protocol_features: Arc::default(),
            core: FinalityCore::create_for_genesis_block(Checksum256::ZERO, BlockSlot::ZERO),
            active_finalizer_policy: Arc::default(),
            active_proposer_policy: Arc::default(),
            transitions: None,
            finalizer_policy_generation: 0,
            last_pending_finalizer_policy_digest: Checksum256::ZERO,
            last_pending_finalizer_policy_start_timestamp: BlockSlot::ZERO,
        }
    }

    #[test]
    fn interned_payloads_are_charged_independently_by_identity() {
        let mut first = record();
        Arc::make_mut(&mut first.active_proposer_policy)
            .proposer_schedule
            .producers
            .push(ProducerAuthority {
                producer_name: Name::EMPTY,
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: WirePublicKey::MlDsa65(Box::new([0; WIRE_MLDSA65_PUBLIC_KEY_LEN])),
                        weight: 1,
                    }],
                }),
            });
        let mut next = first.clone();
        assert_eq!(next.shared_bytes(Some(&first)), 0);
        // An equal policy in a separate allocation must still be charged.
        let policy = Arc::make_mut(&mut next.active_proposer_policy);
        assert_eq!(policy, first.active_proposer_policy.as_ref());
        let pq = next.shared_bytes(Some(&first));
        let policy = Arc::make_mut(&mut next.active_proposer_policy);
        let BlockSigningAuthority::V0(authority) =
            &mut policy.proposer_schedule.producers[0].authority;
        authority.keys[0].key = WirePublicKey::Ed([0; 32]);
        let inline = next.shared_bytes(Some(&first));
        assert_eq!(pq - inline, WIRE_MLDSA65_PUBLIC_KEY_LEN);
        assert_eq!(next.own_bytes(), first.own_bytes());
        let other = record();
        next.active_finalizer_policy = other.active_finalizer_policy;
        assert!(next.shared_bytes(Some(&first)) > inline);
        next.activated_protocol_features = other.activated_protocol_features;
        assert_eq!(next.shared_bytes(Some(&first)), next.shared_bytes(None));
    }

    #[test]
    fn owned_weight_includes_spare_header_and_transition_capacity() {
        let mut entry = record();
        let base = entry.own_bytes();
        let mut extensions = Vec::with_capacity(7);
        extensions.push(Extension {
            kind: 1,
            data: Vec::with_capacity(4096),
        });
        let header_heap =
            extensions.capacity() * size_of::<Extension>() + extensions[0].data.capacity();
        entry.header.header_extensions = extensions;
        assert_eq!(entry.own_bytes(), base + header_heap);

        let mut policy = FinalizerPolicy::default();
        policy
            .finalizers
            .push(antelope_finality::FinalizerAuthority {
                description: String::with_capacity(512),
                weight: 1,
                public_key: antelope_crypto::BlsPublicKey([0; 96]),
            });
        let nested = policy.finalizers.capacity()
            * size_of::<antelope_finality::FinalizerAuthority>()
            + policy.finalizers[0].description.capacity();
        let proposed = vec![(1, policy)];
        let transitions = size_of::<BootstrapPolicyTransitions>()
            + proposed.capacity() * size_of::<(u32, FinalizerPolicy)>()
            + nested;
        entry.transitions = Some(Box::new(BootstrapPolicyTransitions {
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: proposed,
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: None,
        }));
        assert_eq!(entry.own_bytes(), base + header_heap + transitions);
    }
}

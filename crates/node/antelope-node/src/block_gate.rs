//! Cheap admission checks for peer blocks before any signature pre-recovery (PRR-047).
//!
//! Spring `net_plugin` drops a block it already has before decoding it
//! (`dispatcher.have_block(id)`), and `controller::accept_block` checks header linkage and the
//! producer signature before any transaction signature is recovered. Without the equivalent
//! here, every copy of a block relayed by N peers was pre-recovered N times on the shared
//! `PreRecoveryPool`, and unlinkable or forged blocks got a full recovery before the chain
//! writer rejected them.
//!
//! [`BlockGate`] keeps:
//!
//! - a bounded cache of block ids the chain writer accepted (canonical blocks and fork-tree
//!   candidates), fed by the writer itself; callers also consult the fork tree's own node set,
//!   so eviction from this cache never makes a fork-tree block look unknown;
//! - the ids currently dispatched to the writer by any P2P session ("in flight"), so a second
//!   copy that arrives while the first is still being pre-recovered or applied waits for it
//!   instead of being recovered again.
//!
//! [`precheck_header_against_parent`] verifies the scheduled producer and the producer
//! signature of a block whose parent is our head, using the same rules as
//! `SavannaBlockHeaderState::apply_block_header`, so a forged block is rejected for the cost of
//! one ECDSA recovery instead of thousands.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use antelope_chain::authority::pq_key_hint;
use antelope_crypto::{
    CanonicalCheckMode, CryptoBackend, DefaultCryptoBackend, PublicKey, Signature,
};
use antelope_finality::SavannaBlockHeaderState;
use antelope_primitives::{
    BlockSigningAuthority, Checksum256, Name, SignedBlockHeader, TimingSpec, WirePublicKey,
    WireSignature,
};
use tokio::sync::watch;

/// Accepted block ids remembered by [`BlockGate`]. This is only a cache: canonical reversible
/// blocks are also found through the block provider's reversible cache and every fork-tree
/// node (side branches included) through the fork tree's published node set, so an id evicted
/// here during a long finality stall is still known. At 32 bytes per id it stays around a
/// megabyte.
pub(crate) const DEFAULT_KNOWN_BLOCK_IDS: usize = 16_384;

/// Verdict of [`BlockGate::admit`] on a peer block.
#[derive(Debug)]
pub(crate) enum GateAdmission {
    /// The block is at or below LIB: stale, ignored without penalty (Spring "received block
    /// less than froot").
    Stale,
    /// The block is already accepted (fork tree, canonical chain, head or LIB).
    Known,
    /// Another copy of this block is being processed right now; wait for it.
    Duplicate(InFlightWait),
    /// Its `previous` is not a block we have or are processing.
    Unlinkable,
    /// First copy of a linkable block: the caller owns its processing until the token drops.
    Admit(InFlightToken),
}

#[derive(Debug)]
struct InFlightEntry {
    generation: u64,
    done: watch::Receiver<()>,
}

#[derive(Debug, Default)]
struct GateInner {
    known: HashSet<Checksum256>,
    known_order: VecDeque<Checksum256>,
    in_flight: HashMap<Checksum256, InFlightEntry>,
    next_generation: u64,
}

/// Shared dedup and linkability state for peer blocks (PRR-047).
#[derive(Debug)]
pub(crate) struct BlockGate {
    capacity: usize,
    inner: Mutex<GateInner>,
}

impl Default for BlockGate {
    fn default() -> Self {
        Self::new(DEFAULT_KNOWN_BLOCK_IDS)
    }
}

impl BlockGate {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(GateInner::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, GateInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records a block id the chain writer accepted (applied, or added to the fork tree).
    pub(crate) fn record_accepted(&self, block_id: Checksum256) {
        let mut inner = self.lock();
        if inner.known.insert(block_id) {
            inner.known_order.push_back(block_id);
            while inner.known_order.len() > self.capacity {
                if let Some(old) = inner.known_order.pop_front() {
                    inner.known.remove(&old);
                }
            }
        }
    }

    /// A pruned fork no longer supplies an execution parent. Remove its FIFO entry
    /// too, or a subsequent re-admission could expire at the original position.
    pub(crate) fn forget(&self, id: &Checksum256) {
        let mut inner = self.lock();
        if inner.known.remove(id)
            && let Some(index) = inner.known_order.iter().position(|old| old == id)
        {
            inner.known_order.remove(index);
        }
    }

    /// `true` when the chain writer accepted `block_id` (as far as this bounded set remembers).
    pub(crate) fn is_known(&self, block_id: &Checksum256) -> bool {
        self.lock().known.contains(block_id)
    }

    /// Number of blocks currently dispatched to the chain writer through the gate.
    #[cfg(test)]
    pub(crate) fn in_flight_len(&self) -> usize {
        self.lock().in_flight.len()
    }

    /// Classifies a peer block before any pre-recovery.
    ///
    /// `id_known_elsewhere` / `prev_known_elsewhere` say whether the block or its parent is
    /// known outside this gate (head, LIB, canonical reversible cache). They are computed by
    /// the caller before this call so no other lock is ever taken while the gate is locked.
    pub(crate) fn admit(
        self: &Arc<Self>,
        block_id: Checksum256,
        previous: Checksum256,
        block_num: u32,
        lib_block_num: u32,
        id_known_elsewhere: bool,
        prev_known_elsewhere: bool,
    ) -> GateAdmission {
        if block_num <= lib_block_num {
            return GateAdmission::Stale;
        }
        let mut inner = self.lock();
        if id_known_elsewhere || inner.known.contains(&block_id) {
            return GateAdmission::Known;
        }
        if let Some(entry) = inner.in_flight.get(&block_id) {
            return GateAdmission::Duplicate(InFlightWait {
                done: entry.done.clone(),
            });
        }
        let linkable = prev_known_elsewhere
            || inner.known.contains(&previous)
            || inner.in_flight.contains_key(&previous);
        if !linkable {
            return GateAdmission::Unlinkable;
        }
        let generation = inner.next_generation;
        inner.next_generation = inner.next_generation.wrapping_add(1);
        let (done_tx, done_rx) = watch::channel(());
        inner.in_flight.insert(
            block_id,
            InFlightEntry {
                generation,
                done: done_rx,
            },
        );
        GateAdmission::Admit(InFlightToken {
            gate: Arc::clone(self),
            block_id,
            generation,
            _done: done_tx,
        })
    }
}

/// Ownership of one in-flight block (PRR-047). Dropping it, after the chain writer replied,
/// removes the block from the in-flight set and wakes every [`InFlightWait`] for it; by then
/// the writer has already recorded the block as accepted if it was.
#[derive(Debug)]
pub(crate) struct InFlightToken {
    gate: Arc<BlockGate>,
    block_id: Checksum256,
    generation: u64,
    _done: watch::Sender<()>,
}

impl Drop for InFlightToken {
    fn drop(&mut self) {
        let mut inner = self.gate.lock();
        if inner
            .in_flight
            .get(&self.block_id)
            .is_some_and(|e| e.generation == self.generation)
        {
            inner.in_flight.remove(&self.block_id);
        }
        // `_done` drops after this body, waking waiters once the entry is gone.
    }
}

/// Waits until the in-flight copy of a block has been processed (PRR-047).
#[derive(Debug)]
pub(crate) struct InFlightWait {
    done: watch::Receiver<()>,
}

impl InFlightWait {
    /// Resolves once the owning [`InFlightToken`] is dropped.
    pub(crate) async fn wait(mut self) {
        while self.done.changed().await.is_ok() {}
    }
}

/// What [`precheck_header_against_parent`] established about a block that it did not reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderPrecheck {
    /// The header was fully checked: proper Savanna block, scheduled producer, and a producer
    /// signature from the scheduled authority. A later rejection of the block by the chain
    /// writer is not a header failure (PRR-051).
    Verified,
    /// The check could not decide (legacy parent, unresolvable schedule, an authority key
    /// this node cannot parse, or `previous` is not `parent`); the chain writer's validation
    /// decides.
    Undecided,
}

/// Checks the scheduled producer and producer signature of `header` against its parent's
/// header state (PRR-047), mirroring step 3 of `SavannaBlockHeaderState::apply_block_header`.
///
/// Returns `Err` only when the chain writer would certainly reject the block: the child of a
/// proper Savanna block that is not itself a proper Savanna block (or lacks its finality
/// extension), does not advance the timestamp, sets legacy `new_producers`, is not from the
/// producer scheduled for its slot, or whose `producer_signature` does not recover to a key
/// of the scheduled authority. A post-quantum `producer_signature` must name, by `key_hint`, a
/// key of the same scheme in the scheduled authority and verify against it. Anything this
/// check cannot decide cheaply (a legacy parent, an unresolvable schedule) returns
/// `Ok(HeaderPrecheck::Undecided)` and is left to the writer's full validation.
pub(crate) fn precheck_header_against_parent(
    parent: &SavannaBlockHeaderState,
    header: &SignedBlockHeader,
    block_id: &Checksum256,
    timing: &TimingSpec,
) -> Result<HeaderPrecheck, String> {
    let h = &header.header;
    if h.previous != parent.block_id()
        || !parent.header().is_proper_svnn_block()
        || parent.header().is_legacy_block()
    {
        return Ok(HeaderPrecheck::Undecided);
    }
    // The child of a proper Savanna block is validated by `apply_block_header`, which rejects
    // all of these before it looks at anything else.
    if !h.is_proper_svnn_block() {
        return Err(format!(
            "schedule_version {} is not a proper Savanna block",
            h.schedule_version
        ));
    }
    if h.is_legacy_block() {
        return Err("proper Savanna block missing its finality extension".to_owned());
    }
    if h.timestamp <= parent.timestamp() {
        return Err(format!(
            "timestamp slot {} is not after the parent's slot {}",
            h.timestamp.as_u32(),
            parent.timestamp().as_u32()
        ));
    }
    if h.new_producers.is_some() {
        return Err("legacy new_producers set on a Savanna block".to_owned());
    }
    let Ok(scheduled) = parent.producer_for_block_at(h.timestamp, timing) else {
        return Ok(HeaderPrecheck::Undecided);
    };
    if h.producer != scheduled.producer_name {
        return Err(format!(
            "producer {} is not the scheduled producer {} for slot {}",
            h.producer,
            scheduled.producer_name,
            h.timestamp.as_u32()
        ));
    }
    let BlockSigningAuthority::V0(auth) = &scheduled.authority;
    let sig = Signature::try_from(&header.producer_signature)
        .map_err(|e| format!("unusable producer_signature: {e}"))?;
    if let WireSignature::MlDsa { key_hint, .. }
    | WireSignature::MlDsa65 { key_hint, .. }
    | WireSignature::FnDsa512 { key_hint, .. }
    | WireSignature::FnDsa1024 { key_hint, .. }
    | WireSignature::Lms { key_hint, .. } = &header.producer_signature
    {
        return precheck_pq_producer_signature(
            auth.keys.iter().map(|kw| &kw.key),
            &header.producer_signature,
            key_hint,
            &sig,
            block_id,
            scheduled.producer_name,
        );
    }
    let key = DefaultCryptoBackend
        .recover_key(block_id, &sig, CanonicalCheckMode::EnforceCanonical)
        .map_err(|e| format!("producer_signature does not recover: {e}"))?;
    let in_authority = auth
        .keys
        .iter()
        .any(|kw| PublicKey::try_from(&kw.key).is_ok_and(|k| k == key));
    if in_authority {
        Ok(HeaderPrecheck::Verified)
    } else {
        Err(format!(
            "producer_signature is not from a key of {}'s block signing authority",
            scheduled.producer_name
        ))
    }
}

/// Post-quantum half of [`precheck_header_against_parent`] (PRR-047). A non-recoverable
/// `ML-DSA` or `LMS` producer signature names its key through `key_hint`
/// (`SHA-256(public key)`); like `verify_producer_signatures` in the chain writer, the block is
/// rejected unless a key of the same scheme in the scheduled authority has that hint, and the
/// signature is then verified against that one key. Both are cheap next to the transaction
/// signature pre-recovery a forged block would otherwise get: any peer could otherwise sign a
/// block under the scheduled producer's (public) name with random PQ bytes, on any chain,
/// and have its whole body pre-recovered before the writer rejected it.
fn wire_sig_matches_pq_key(wire_sig: &WireSignature, key: &WirePublicKey) -> bool {
    matches!(
        (wire_sig, key),
        (WireSignature::MlDsa { .. }, WirePublicKey::MlDsa(_))
            | (WireSignature::MlDsa65 { .. }, WirePublicKey::MlDsa65(_))
            | (WireSignature::FnDsa512 { .. }, WirePublicKey::FnDsa512(_))
            | (WireSignature::FnDsa1024 { .. }, WirePublicKey::FnDsa1024(_))
            | (WireSignature::Lms { .. }, WirePublicKey::Lms(_))
    )
}

fn precheck_pq_producer_signature<'a>(
    authority_keys: impl Iterator<Item = &'a WirePublicKey>,
    wire_sig: &WireSignature,
    key_hint: &[u8; 32],
    sig: &Signature,
    block_id: &Checksum256,
    producer: Name,
) -> Result<HeaderPrecheck, String> {
    let matched = authority_keys
        .filter(|key| wire_sig_matches_pq_key(wire_sig, key))
        .find(|key| pq_key_hint(key).as_ref() == Some(key_hint));
    let Some(wire_key) = matched else {
        return Err(format!(
            "post-quantum producer_signature matches no key of {producer}'s block signing authority"
        ));
    };
    // An authority key this node cannot use is the chain writer's call, not the peer's fault.
    let Ok(key) = PublicKey::try_from(wire_key) else {
        return Ok(HeaderPrecheck::Undecided);
    };
    match DefaultCryptoBackend.verify_signature(&key, block_id.as_bytes(), sig) {
        Ok(true) => Ok(HeaderPrecheck::Verified),
        Ok(false) => Err(format!(
            "post-quantum producer_signature does not verify against {producer}'s key"
        )),
        Err(e) => Err(format!(
            "post-quantum producer_signature does not verify: {e}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u32, tag: u8) -> Checksum256 {
        let mut b = [tag; 32];
        b[0..4].copy_from_slice(&n.to_be_bytes());
        Checksum256::from_bytes(b)
    }

    #[test]
    fn prr047_gate_classifies_stale_known_duplicate_unlinkable_and_admits_once() {
        let gate = Arc::new(BlockGate::new(4));
        // Stale wins over everything.
        assert!(matches!(
            gate.admit(id(10, 1), id(9, 1), 10, 10, true, true),
            GateAdmission::Stale
        ));
        // Unknown parent.
        assert!(matches!(
            gate.admit(id(11, 1), id(10, 9), 11, 10, false, false),
            GateAdmission::Unlinkable
        ));
        // Parent known elsewhere (head): admitted once; the second copy is a duplicate.
        let token = match gate.admit(id(11, 1), id(10, 1), 11, 10, false, true) {
            GateAdmission::Admit(t) => t,
            other => panic!("expected Admit, got {other:?}"),
        };
        assert!(matches!(
            gate.admit(id(11, 1), id(10, 1), 11, 10, false, true),
            GateAdmission::Duplicate(_)
        ));
        // A child of the in-flight block is linkable (pipelined sync).
        let child = match gate.admit(id(12, 1), id(11, 1), 12, 10, false, false) {
            GateAdmission::Admit(t) => t,
            other => panic!("expected Admit for the child, got {other:?}"),
        };
        assert_eq!(gate.in_flight_len(), 2);
        gate.record_accepted(id(11, 1));
        drop(token);
        drop(child);
        assert_eq!(gate.in_flight_len(), 0);
        assert!(matches!(
            gate.admit(id(11, 1), id(10, 1), 11, 10, false, true),
            GateAdmission::Known
        ));
        // A known parent keeps children linkable after the in-flight entry is gone.
        assert!(matches!(
            gate.admit(id(12, 2), id(11, 1), 12, 10, false, false),
            GateAdmission::Admit(_)
        ));
    }

    #[test]
    fn pruned_parent_is_unlinkable_until_readmitted() {
        let gate = Arc::new(BlockGate::new(2));
        let parent = id(11, 1);
        gate.record_accepted(parent);
        gate.forget(&parent);
        assert!(matches!(
            gate.admit(id(12, 2), parent, 12, 10, false, false),
            GateAdmission::Unlinkable
        ));
        assert!(matches!(
            gate.admit(parent, id(10, 1), 11, 10, false, true),
            GateAdmission::Admit(_)
        ));
        gate.record_accepted(parent);
        gate.record_accepted(id(11, 2));
        assert!(gate.is_known(&parent));
    }

    #[test]
    fn prr047_gate_failed_copy_releases_the_id_for_an_honest_copy() {
        let gate = Arc::new(BlockGate::new(4));
        let token = match gate.admit(id(5, 3), id(4, 3), 5, 1, false, true) {
            GateAdmission::Admit(t) => t,
            other => panic!("expected Admit, got {other:?}"),
        };
        // The first copy failed validation: not recorded as accepted.
        drop(token);
        assert!(matches!(
            gate.admit(id(5, 3), id(4, 3), 5, 1, false, true),
            GateAdmission::Admit(_)
        ));
    }

    /// PRR-047: a post-quantum producer signature passes the header pre-check only when its
    /// `key_hint` names a key of the same scheme in the scheduled authority and it verifies
    /// against that key. Before, any `ML-DSA`/`LMS` signature was `Undecided` and the block was
    /// pre-recovered in full, so a forged one on a chain whose producers hold only classical
    /// keys cost thousands of signature recoveries.
    #[test]
    fn prr047_post_quantum_producer_signature_needs_a_matching_verifying_authority_key() {
        use antelope_crypto::mldsa::MlDsaSecretKey;
        use antelope_primitives::{WIRE_MLDSA87_SIGNATURE_LEN, WIRE_PQ_KEY_HINT_LEN};
        use std::str::FromStr;

        let producer = Name::from_str("prodpq").unwrap();
        let block_id = id(42, 0x5C);
        let run = |keys: &[WirePublicKey], wire_sig: &WireSignature| {
            let (WireSignature::MlDsa { key_hint, .. } | WireSignature::Lms { key_hint, .. }) =
                wire_sig
            else {
                panic!("post-quantum signature expected");
            };
            let sig = Signature::try_from(wire_sig).expect("well-formed signature");
            precheck_pq_producer_signature(
                keys.iter(),
                wire_sig,
                key_hint,
                &sig,
                &block_id,
                producer,
            )
        };
        let random_sig = |key_hint| WireSignature::MlDsa {
            key_hint,
            sig: Box::new([0x33; WIRE_MLDSA87_SIGNATURE_LEN]),
        };

        // An authority holding only a classical key: nothing can match, reject.
        let k1_only = [WirePublicKey::K1([0x02; 33])];
        let err = run(&k1_only, &random_sig([0x5A; WIRE_PQ_KEY_HINT_LEN]))
            .expect_err("no PQ key in the authority");
        assert!(err.contains("matches no key"), "{err}");

        let sk = MlDsaSecretKey::generate_from_seed(&[0x11; 32]);
        let pq_key = sk.public_key().to_wire();
        let authority = [WirePublicKey::K1([0x02; 33]), pq_key];
        // A hint that is not the authority key's.
        assert!(
            run(&authority, &random_sig([0x5A; WIRE_PQ_KEY_HINT_LEN]))
                .expect_err("unknown hint")
                .contains("matches no key")
        );
        // The authority key's (public) hint with forged signature bytes.
        let err = run(&authority, &random_sig(sk.key_hint())).expect_err("forged bytes");
        assert!(err.contains("does not verify"), "{err}");
        // The hint of an ML-DSA key on an LMS signature: another scheme, no match.
        let lms_sig = WireSignature::Lms {
            key_hint: sk.key_hint(),
            sig: vec![0u8; 64],
        };
        if Signature::try_from(&lms_sig).is_ok() {
            assert!(run(&authority, &lms_sig).is_err());
        }
        // A real signature by the scheduled key over the block id.
        let good = sk.sign_wire(block_id.as_bytes()).expect("sign");
        assert_eq!(run(&authority, &good), Ok(HeaderPrecheck::Verified));
        // The same signature over another block does not verify.
        let other_id = id(43, 0x5C);
        let sig = Signature::try_from(&good).unwrap();
        assert!(
            precheck_pq_producer_signature(
                authority.iter(),
                &good,
                &sk.key_hint(),
                &sig,
                &other_id,
                producer,
            )
            .is_err()
        );
    }

    #[test]
    fn prr047_known_set_is_bounded() {
        let gate = BlockGate::new(3);
        for n in 1..=5 {
            gate.record_accepted(id(n, 7));
        }
        assert!(!gate.is_known(&id(1, 7)));
        assert!(!gate.is_known(&id(2, 7)));
        assert!(gate.is_known(&id(3, 7)));
        assert!(gate.is_known(&id(5, 7)));
        assert_eq!(gate.lock().known.len(), 3);
    }

    #[tokio::test]
    async fn prr047_duplicate_waits_until_the_first_copy_is_done() {
        let gate = Arc::new(BlockGate::new(8));
        let token = match gate.admit(id(7, 1), id(6, 1), 7, 1, false, true) {
            GateAdmission::Admit(t) => t,
            other => panic!("expected Admit, got {other:?}"),
        };
        let GateAdmission::Duplicate(wait) = gate.admit(id(7, 1), id(6, 1), 7, 1, false, true)
        else {
            panic!("expected Duplicate");
        };
        let waiter = tokio::spawn(wait.wait());
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(!waiter.is_finished(), "must wait for the first copy");
        gate.record_accepted(id(7, 1));
        drop(token);
        tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("waiter wakes")
            .expect("join");
        assert!(gate.is_known(&id(7, 1)));
    }

    #[test]
    fn block_gate_accepts_and_verifies_mldsa65_fndsa512_and_fndsa1024_producer_signatures() {
        use antelope_crypto::{FnDsa512SecretKey, FnDsa1024SecretKey, MlDsa65SecretKey};

        let producer: Name = "prod.pq".parse().unwrap();
        let block_id = id(99, 0xA1);
        let other_id = id(100, 0xA2);

        let sk_mldsa65 = MlDsa65SecretKey::generate_from_seed(&[0x31u8; 32]);
        let pk_mldsa65 = sk_mldsa65.public_key().to_wire();
        let sig_mldsa65 = sk_mldsa65
            .sign_wire(block_id.as_bytes())
            .expect("mldsa65 sign");

        let sk_fn512 = FnDsa512SecretKey::generate_from_seed(&[0x42u8; 32]);
        let pk_fn512 = sk_fn512.public_key().to_wire();
        let sig_fn512 = sk_fn512.sign_wire(block_id.as_bytes()).expect("fn512 sign");

        let sk_fn1024 = FnDsa1024SecretKey::generate_from_seed(&[0x53u8; 32]);
        let pk_fn1024 = sk_fn1024.public_key().to_wire();
        let sig_fn1024 = sk_fn1024
            .sign_wire(block_id.as_bytes())
            .expect("fn1024 sign");

        let authority = vec![pk_mldsa65.clone(), pk_fn512.clone(), pk_fn1024.clone()];
        let check = |keys: &[WirePublicKey], wire_sig: &WireSignature, bid: &Checksum256| {
            let hint = match wire_sig {
                WireSignature::MlDsa { key_hint, .. }
                | WireSignature::MlDsa65 { key_hint, .. }
                | WireSignature::FnDsa512 { key_hint, .. }
                | WireSignature::FnDsa1024 { key_hint, .. }
                | WireSignature::Lms { key_hint, .. } => key_hint,
                _ => panic!("expected PQ wire signature"),
            };
            let sig = Signature::try_from(wire_sig).expect("decode sig");
            precheck_pq_producer_signature(keys.iter(), wire_sig, hint, &sig, bid, producer)
        };

        // 1. Valid signatures verify cleanly for all 3 new Wave 3 PQ schemes.
        assert_eq!(
            check(&authority, &sig_mldsa65, &block_id),
            Ok(HeaderPrecheck::Verified)
        );
        assert_eq!(
            check(&authority, &sig_fn512, &block_id),
            Ok(HeaderPrecheck::Verified)
        );
        assert_eq!(
            check(&authority, &sig_fn1024, &block_id),
            Ok(HeaderPrecheck::Verified)
        );

        // 2. Wrong block ID fails verification.
        assert!(check(&authority, &sig_mldsa65, &other_id).is_err());
        assert!(check(&authority, &sig_fn512, &other_id).is_err());
        assert!(check(&authority, &sig_fn1024, &other_id).is_err());

        // 3. Cross-scheme mismatch (e.g., ML-DSA-65 sig against authority holding only FN-DSA-512)
        //    is rejected before signature verification.
        assert!(check(&[pk_fn512], &sig_mldsa65, &block_id).is_err());
        assert!(check(&[pk_mldsa65], &sig_fn1024, &block_id).is_err());
    }
}

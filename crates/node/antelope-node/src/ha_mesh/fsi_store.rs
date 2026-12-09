//! Synchronous quorum-ACK / async Savanna `safety.dat` (`SB-04`) replication wrapper for
//! `[ha_mesh]`.
//!
//! Plugs directly into [`crate::producer::FinalizerVoterPool`] as a [`SafetyStore`]:
//! - Before every BLS12-381 vote:
//!   1. Verifies [`HaSigningGate::is_signing_allowed_now()`] (fails closed if fenced/standby).
//!   2. Atomically `fsync`s the updated watermark to the local [`FileSafetyStore`].
//!   3. Exports CRC-32-verified `safety.dat` bytes and dispatches them over `[ha_mesh]`.
//!   4. In [`FsiSyncMode::Quorum`], blocks strictly until `quorum - 1` remote peers confirm
//!      durable `fsync` within `fsi_sync_timeout_ms` — if quorum ACK fails or times out,
//!      returns `Err(SafetyStoreError::Io(...))` so [`antelope_finality::SavannaFinalityEngine`]
//!      aborts strictly *before* signing or broadcasting the BLS vote!
//!   5. In [`FsiSyncMode::Async`], fires non-blocking replication and returns immediately.
//! - Inbound `safety.dat` bytes from an active leader (or witness on election) monotonically
//!   merge into the exact same [`FileSafetyStore`] via [`FileSafetyStore::merge_monotonic_from_bytes`].
//!
//! Zero `unsafe` code throughout.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_crypto::BlsPublicKey;
use antelope_finality::{FileSafetyStore, FinalizerSafetyInfo, SafetyStore, SafetyStoreError};

use super::{FsiSyncMode, HaSigningGate};

/// Replication request sent synchronously from the consensus writer thread to [`super::HaMeshService`].
#[derive(Debug)]
pub struct FsiReplicateCommand {
    /// Active lease epoch under which this vote watermark was generated.
    pub epoch: u64,
    /// Full CRC-32-verified `safety.dat` binary payload.
    pub safety_bytes: Vec<u8>,
    /// Optional oneshot channel used in [`FsiSyncMode::Quorum`] to await quorum peer `fsync` ACKs.
    pub ack_tx: Option<std::sync::mpsc::SyncSender<Result<u64, String>>>,
}

/// Thread-safe handle allowing [`HaSafetyStore`] (on the synchronous consensus writer OS thread)
/// to push `safety.dat` updates into the async [`super::HaMeshService`].
#[derive(Clone)]
pub struct FsiReplicationDispatcher {
    tx: tokio::sync::mpsc::UnboundedSender<FsiReplicateCommand>,
    mode: FsiSyncMode,
    timeout: Duration,
}

impl std::fmt::Debug for FsiReplicationDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FsiReplicationDispatcher")
            .field("mode", &self.mode)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl FsiReplicationDispatcher {
    /// Constructs a dispatcher backed by `tx`.
    #[must_use]
    pub const fn new(
        tx: tokio::sync::mpsc::UnboundedSender<FsiReplicateCommand>,
        mode: FsiSyncMode,
        timeout: Duration,
    ) -> Self {
        Self { tx, mode, timeout }
    }

    /// Replicates `safety_bytes` for `epoch`, awaiting quorum ACKs when `mode == FsiSyncMode::Quorum`.
    pub fn replicate(&self, epoch: u64, safety_bytes: Vec<u8>) -> Result<(), SafetyStoreError> {
        match self.mode {
            FsiSyncMode::Async => {
                let _ = self.tx.send(FsiReplicateCommand {
                    epoch,
                    safety_bytes,
                    ack_tx: None,
                });
                Ok(())
            }
            FsiSyncMode::Quorum => {
                let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
                self.tx
                    .send(FsiReplicateCommand {
                        epoch,
                        safety_bytes,
                        ack_tx: Some(ack_tx),
                    })
                    .map_err(|_| {
                        SafetyStoreError::Io(
                            "ha_mesh FSI replication service stopped; refusing vote (SB-04 fail-closed)"
                                .to_owned(),
                        )
                    })?;
                match ack_rx.recv_timeout(self.timeout) {
                    Ok(Ok(_seq)) => Ok(()),
                    Ok(Err(reason)) => Err(SafetyStoreError::Io(format!(
                        "ha_mesh quorum safety.dat replication failed: {reason}"
                    ))),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        Err(SafetyStoreError::Io(format!(
                            "ha_mesh quorum safety.dat replication timed out after {}ms; refusing vote (SB-04 fail-closed)",
                            self.timeout.as_millis()
                        )))
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        Err(SafetyStoreError::Io(
                            "ha_mesh quorum safety.dat channel disconnected; refusing vote"
                                .to_owned(),
                        ))
                    }
                }
            }
        }
    }
}

/// Replicated, lease-fenced [`SafetyStore`] wrapping [`FileSafetyStore`].
#[derive(Clone)]
pub struct HaSafetyStore {
    inner: Arc<Mutex<FileSafetyStore>>,
    gate: HaSigningGate,
    dispatcher: Option<FsiReplicationDispatcher>,
}

impl std::fmt::Debug for HaSafetyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HaSafetyStore")
            .field("managed", &self.gate.is_managed())
            .field("has_dispatcher", &self.dispatcher.is_some())
            .finish()
    }
}

impl HaSafetyStore {
    /// Wraps a local [`FileSafetyStore`] in standalone pass-through mode (zero HA overhead).
    #[must_use]
    pub fn standalone(store: FileSafetyStore) -> Self {
        Self {
            inner: Arc::new(Mutex::new(store)),
            gate: HaSigningGate::standalone_always_open(),
            dispatcher: None,
        }
    }

    /// Wraps a local [`FileSafetyStore`] with `[ha_mesh]` lease fencing and live FSI replication.
    #[must_use]
    pub fn managed(
        store: FileSafetyStore,
        gate: HaSigningGate,
        dispatcher: FsiReplicationDispatcher,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(store)),
            gate,
            dispatcher: Some(dispatcher),
        }
    }

    /// Wraps a local [`FileSafetyStore`] with `[ha_mesh]` lease fencing, skipping Phase 1
    /// `FsiReplicate` broadcasts because Phase 2 Threshold BLS12-381 cosigning atomically persists
    /// `proposed_fsi` on every remote cosigner's independent `safety.dat` during the 1-RTT sign RPC.
    #[must_use]
    pub fn managed_threshold(store: FileSafetyStore, gate: HaSigningGate) -> Self {
        Self {
            inner: Arc::new(Mutex::new(store)),
            gate,
            dispatcher: None,
        }
    }

    /// Strict independent `SB-04` persistence used by a remote Threshold BLS12-381 cosigner
    /// (Standby producer or Witness) BEFORE computing its partial signature share.
    ///
    /// Enforces `FileSafetyStore::persist_before_vote` (strict slot monotonicity + lock safety +
    /// atomic `fsync`) independently of the local `HaSigningGate` (since cosigners are not Active).
    pub fn persist_cosigner_vote_strict(
        &self,
        group_public_key: &BlsPublicKey,
        proposed_fsi: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| SafetyStoreError::Io("HaSafetyStore lock poisoned".to_owned()))?;
        guard.persist_before_vote(group_public_key, proposed_fsi)
    }

    /// Exports current persisted `safety.dat` bytes (empty if no record has been persisted yet).
    pub fn export_snapshot_bytes(&self) -> Result<Vec<u8>, SafetyStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| SafetyStoreError::Io("HaSafetyStore lock poisoned".to_owned()))?;
        if guard.records().is_empty() && guard.pq_records().is_empty() {
            return Ok(Vec::new());
        }
        guard.export_bytes()
    }

    /// Monotonically merges inbound CRC-32-verified `safety.dat` bytes received from a peer or
    /// witness and atomically `fsync`s to disk iff any watermark advanced.
    pub fn merge_inbound_bytes(&self, bytes: &[u8]) -> Result<bool, SafetyStoreError> {
        if bytes.is_empty() {
            return Ok(false);
        }
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| SafetyStoreError::Io("HaSafetyStore lock poisoned".to_owned()))?;
        guard.merge_monotonic_from_bytes(bytes)
    }

    /// Returns whether this store is backed by an active `[ha_mesh]` signing gate.
    #[must_use]
    pub const fn gate(&self) -> &HaSigningGate {
        &self.gate
    }
}

impl SafetyStore for HaSafetyStore {
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<FinalizerSafetyInfo>, SafetyStoreError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| SafetyStoreError::Io("HaSafetyStore lock poisoned".to_owned()))?;
        guard.load(public_key)
    }

    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        // 1. Fail-closed lease gate BEFORE mutating disk or signing a BLS vote.
        if !self.gate.is_signing_allowed_now() {
            return Err(SafetyStoreError::Io(
                "ha_mesh signing gate is fenced/standby; refusing finalizer vote".to_owned(),
            ));
        }

        // 2. Durable local atomic-fsync first (SB-04 local barrier).
        let (encoded, epoch) = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| SafetyStoreError::Io("HaSafetyStore lock poisoned".to_owned()))?;
            guard.persist_before_vote(public_key, info)?;
            let bytes = guard.export_bytes()?;
            (bytes, self.gate.current_epoch())
        };

        // 3. Replicate across [ha_mesh] (blocking for quorum ACKs in `FsiSyncMode::Quorum`).
        if let Some(dispatcher) = &self.dispatcher {
            dispatcher.replicate(epoch, encoded)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_crypto::bls_public_key_from_secret;
    use antelope_finality::BlockRef;
    use antelope_primitives::{BlockSlot, Checksum256};

    fn sample_pk() -> BlsPublicKey {
        let mut sk = [0u8; 32];
        sk[0] = 7;
        bls_public_key_from_secret(&sk).unwrap()
    }

    fn sample_fsi(slot: u32) -> FinalizerSafetyInfo {
        let mut id = [0u8; 32];
        id[0..4].copy_from_slice(&slot.to_be_bytes());
        let br = BlockRef::new(
            Checksum256::from_bytes(id),
            BlockSlot::new(slot),
            Checksum256::ZERO,
            1,
            0,
        );
        FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        }
    }

    #[test]
    fn ha_safety_store_blocks_vote_when_fenced_or_quorum_times_out_and_merges_monotonically() {
        let tmp = tempfile::tempdir().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        // Lease time is on a manual clock so host load cannot expire the lease mid-test.
        let clock = super::super::ManualClock::new(1_000_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock.clone()));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let disp =
            FsiReplicationDispatcher::new(tx, FsiSyncMode::Quorum, Duration::from_millis(40));
        let mut store = HaSafetyStore::managed(file, gate.clone(), disp);
        let pk = sample_pk();

        // 1. Standby / fenced gate MUST reject persist_before_vote.
        assert!(store.persist_before_vote(&pk, &sample_fsi(10)).is_err());

        // 2. Active gate without quorum ACK MUST time out fail-closed.
        gate.grant_lease(1, clock.now() + 5_000);
        assert!(store.persist_before_vote(&pk, &sample_fsi(10)).is_err());
        let cmd = rx.try_recv().expect("replication command queued");
        assert_eq!(cmd.epoch, 1);
        assert!(!cmd.safety_bytes.is_empty());

        // 3. Active gate WITH quorum ACK succeeds cleanly! A second dispatcher over the same
        //    channel waits long enough that a loaded host cannot turn the ACK into a timeout.
        let (tx_ok, mut rx_ok) = tokio::sync::mpsc::unbounded_channel();
        let disp_ok =
            FsiReplicationDispatcher::new(tx_ok, FsiSyncMode::Quorum, Duration::from_secs(60));
        let mut store = HaSafetyStore {
            dispatcher: Some(disp_ok),
            ..store
        };
        let handle = std::thread::spawn(move || {
            let c = rx_ok.blocking_recv().expect("cmd");
            c.ack_tx.unwrap().send(Ok(1)).unwrap();
        });
        store.persist_before_vote(&pk, &sample_fsi(20)).unwrap();
        handle.join().unwrap();
        drop(rx);

        // 4. Monotonic inbound merge advances forward to slot 30 and ignores stale slot 15!
        let file_peer =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("peer.dat")).unwrap();
        let mut peer_store = HaSafetyStore::standalone(file_peer);
        peer_store
            .persist_before_vote(&pk, &sample_fsi(30))
            .unwrap();
        let bytes_30 = peer_store.export_snapshot_bytes().unwrap();
        assert!(store.merge_inbound_bytes(&bytes_30).unwrap());
        assert_eq!(
            store
                .load(&pk)
                .unwrap()
                .unwrap()
                .last_vote
                .unwrap()
                .timestamp,
            BlockSlot::new(30)
        );
        // Stale bytes from earlier slot 10 must NOT regress slot 30!
        assert!(!store.merge_inbound_bytes(&cmd.safety_bytes).unwrap());
        assert_eq!(
            store
                .load(&pk)
                .unwrap()
                .unwrap()
                .last_vote
                .unwrap()
                .timestamp,
            BlockSlot::new(30)
        );
    }
}

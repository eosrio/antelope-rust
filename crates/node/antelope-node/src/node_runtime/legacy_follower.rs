//! Single-writer legacy DPoS fork choice. Only the selected path owns execution undo
//! sessions. Side branches retain signed blocks, never independent copies of the database.

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;

use antelope_chain::{
    ChainError, ExecutionTier, exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState,
    state_wasm_config_to_frontend,
};
use antelope_primitives::{BlockHeader, ChainSpec, Checksum256, FcDecode, FcEncode, SignedBlock};
use antelope_state::{
    ChainState, DEFAULT_MAX_REVERSIBLE_BLOCKS, DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES,
    FinalizedBackend, StateError,
};
use anyhow::{Context, Result, ensure};

use crate::block_log::{BlockLog, ForkDbEntry, ForkDbStore};

pub(super) struct LegacyFollower<B: FinalizedBackend> {
    state: ChainState<B>,
    executor: LegacyBlockExecutor,
    // Front is the durable anchor, not necessarily the DPoS LIB implied by its own votes.
    path: VecDeque<LegacyReplayState>,
    fork_db: ForkDbStore,
    payload_bytes: u64,
    pending_persist: u32,
    failed: bool,
}

fn require_legacy(block: &SignedBlock) -> Result<()> {
    ensure!(
        !block.is_proper_svnn_block() && block.signed_header.header.is_legacy_block(),
        "legacy DPoS follower cannot accept transition or Savanna block #{}",
        block.block_num()
    );
    Ok(())
}

fn rank(head: &LegacyReplayState) -> (u32, u32, Checksum256) {
    (
        head.last_irreversible_block_num(),
        head.header().block_num(),
        head.block_id(),
    )
}

impl<B: FinalizedBackend> LegacyFollower<B> {
    pub(super) fn open(
        mut state: ChainState<B>,
        spec: ChainSpec,
        tier: ExecutionTier,
        cache_dir: Option<PathBuf>,
        fork_db: ForkDbStore,
        log: &mut BlockLog,
        before_commit: &mut impl FnMut(&mut BlockLog, &ForkDbEntry, bool) -> Result<()>,
    ) -> Result<Self> {
        let mut anchor = LegacyReplayState::from_chain_state(spec, &mut state)?;
        let gp = state
            .get_global_property()?
            .context("missing global properties")?;
        let wasm_config = state_wasm_config_to_frontend(&gp.wasm_configuration);
        let mut executor = LegacyBlockExecutor::new(tier, &wasm_config, cache_dir)?;

        // A crash between log sync and the backend commit can leave a finalized suffix.
        // Its votes may still lag the log tip. Authenticate and execute it as the fixed
        // prefix, without materializing the entire log or allowing a competing fork to win.
        let mut height = anchor.header().block_num();
        let last = log.last_block_num().unwrap_or(0);
        while height < last {
            height += 1;
            let raw = log
                .get_raw_block_by_num(height)?
                .with_context(|| format!("missing finalized block #{height}"))?;
            let block = SignedBlock::from_fc_bytes_exact(&raw, "finalized signed block")?;
            require_legacy(&block)?;
            ensure!(
                block.block_num() == height
                    && log.get_block_id_by_num(height)? == Some(block.block_id()?),
                "finalized block #{height} disagrees with block log index"
            );
            anchor = anchor
                .apply_block(&mut state, &mut executor, &block)
                .with_context(|| format!("replaying finalized legacy block #{height}"))?;
            state.commit_irreversible_with_sync(height, true)?;
        }

        let mut follower = Self {
            state,
            executor,
            path: VecDeque::from([anchor]),
            fork_db,
            payload_bytes: 0,
            pending_persist: 0,
            failed: false,
        };
        let count = follower.fork_db.len();
        for entry in follower.fork_db.entries() {
            ensure!(
                BlockHeader::num_from_id(&entry.block_id) == entry.block_num,
                "invalid fork_db height for {}",
                entry.block_id
            );
        }
        follower.prune();
        ensure!(
            !follower.over_budget(),
            "legacy fork_db exceeds reversible limits"
        );
        // ForkDbStore is a BTreeMap keyed by ID; its big-endian height prefix puts
        // every parent before its children. No branch gets finality until all candidates
        // have been verified, including losing siblings of the recovered head.
        let ids: Vec<_> = follower.ids().collect();
        for id in ids {
            let entry = follower
                .fork_db
                .get_by_id(&id)
                .expect("retained during replay");
            let block = SignedBlock::from_fc_bytes_exact(&entry.raw_signed_block, "fork_db block")?;
            require_legacy(&block)?;
            ensure!(
                block.block_id()? == id && block.signed_header.header.previous == entry.previous_id,
                "legacy fork_db metadata mismatch for {id}"
            );
            follower
                .consider(&block)
                .with_context(|| format!("replaying legacy fork_db block {id}"))?;
        }
        follower.finalize(&mut |entry, last| before_commit(log, entry, last))?;
        if follower.fork_db.len() != count {
            follower.fork_db.persist()?;
        }
        Ok(follower)
    }

    pub(super) fn push(
        &mut self,
        block: &SignedBlock,
        raw: &[u8],
        before_commit: &mut impl FnMut(&ForkDbEntry, bool) -> Result<()>,
    ) -> Result<bool> {
        ensure!(
            !self.failed,
            "legacy follower requires restart after storage failure"
        );
        require_legacy(block)?;
        let id = block.block_id()?;
        if self.known(&id) {
            return Ok(false);
        }
        let height = block.block_num();
        ensure!(
            height > self.lib().0,
            "legacy block #{height} conflicts with durable LIB"
        );
        // Keep exactly the bytes authenticated by apply_block. A mismatch must never
        // become the input to a later switch, startup replay, or irreversible log append.
        let packed = block.to_fc_bytes()?;
        ensure!(
            packed == raw,
            "legacy block #{height} does not match wire bytes"
        );
        self.fork_db.insert(ForkDbEntry {
            block_num: height,
            block_id: id,
            previous_id: block.signed_header.header.previous,
            raw_signed_block: packed,
        })?;
        let changed = match self.consider(block) {
            Ok(changed) => changed,
            Err(err) => {
                self.fork_db.remove(&id);
                return Err(err);
            }
        };
        // After selecting a valid block, failure of any durability step requires a
        // restart. In particular, never keep accepting blocks after a partial log append.
        self.failed = true;
        self.payload_bytes += raw.len() as u64;
        if changed {
            self.finalize(before_commit)?;
        }
        self.trim_side_branches()?;
        // Persist rewrites the whole tree. Count admissions rather than LIB changes
        // so even a stalled network checkpoints its reversible branches periodically.
        self.pending_persist += 1;
        if self.pending_persist >= super::RUNTIME_DURABLE_SYNC_INTERVAL_BLOCKS {
            self.fork_db.persist()?;
            self.pending_persist = 0;
        }
        self.failed = false;
        Ok(changed)
    }

    fn consider(&mut self, block: &SignedBlock) -> Result<bool> {
        let parent = block.signed_header.header.previous;
        if !self.known(&parent) {
            return Err(ChainError::UnknownParent {
                block_num: block.block_num(),
                previous: parent,
            }
            .into());
        }
        let old = rank(self.tip());
        self.failed = true;
        self.switch_to(parent)?;
        let result = self.extend(block);
        if result.is_ok() && rank(self.tip()) > old {
            self.failed = false;
            return Ok(true);
        }
        // Failed execution leaves us at the candidate's parent. A valid losing child
        // must also be popped. Both cases restore the old branch from verified bytes.
        self.switch_to(old.2)?;
        self.failed = matches!(
            result,
            Err(ChainError::State(
                StateError::Backend(_) | StateError::NoActiveUndoSession
            ))
        );
        result?;
        Ok(false)
    }

    fn extend(&mut self, block: &SignedBlock) -> Result<(), ChainError> {
        let child = self.path.back().expect("durable anchor").apply_block(
            &mut self.state,
            &mut self.executor,
            block,
        )?;
        self.path.push_back(child);
        Ok(())
    }

    // Move execution and the header/feature/vote history together. Only previously
    // authenticated blocks can be on this path; an inability to restore one is fatal.
    fn switch_to(&mut self, mut id: Checksum256) -> Result<()> {
        if id == self.id() {
            return Ok(());
        }
        let mut suffix = Vec::new();
        while self
            .at(BlockHeader::num_from_id(&id))
            .is_none_or(|h| h.block_id() != id)
        {
            let entry = self
                .fork_db
                .get_by_id(&id)
                .context("disconnected legacy branch")?;
            suffix.push(id);
            id = entry.previous_id;
        }
        while self.id() != id {
            let expected = (self.head().block_num(), self.id());
            ensure!(
                self.state.pop_reversible_block()? == Some(expected),
                "legacy undo history disagrees with selected fork"
            );
            self.path.pop_back();
        }
        for child in suffix.into_iter().rev() {
            let entry = self.fork_db.get_by_id(&child).expect("connected branch");
            let block = SignedBlock::from_fc_bytes_exact(&entry.raw_signed_block, "legacy fork")?;
            self.extend(&block)?;
        }
        Ok(())
    }

    fn finalize(
        &mut self,
        before_commit: &mut impl FnMut(&ForkDbEntry, bool) -> Result<()>,
    ) -> Result<()> {
        let old = self.lib().0;
        let lib = self.tip().last_irreversible_block_num();
        if lib <= old {
            return Ok(());
        }
        for height in old + 1..=lib {
            let entry = self
                .canonical(height)
                .context("missing legacy block at LIB advancement")?;
            before_commit(entry, height == lib)?;
        }
        self.state.commit_irreversible_with_sync(lib, true)?;
        self.path.drain(..(lib - old) as usize);
        self.prune();
        Ok(())
    }

    fn prune(&mut self) {
        let (height, anchor) = self.lib();
        // A lagging disk image need not contain the losing parent at LIB. Remove
        // detached children at LIB+1 and propagate that decision in height order.
        self.fork_db.prune_irreversible(height);
        self.payload_bytes = 0;
        let mut stale = HashSet::new();
        for entry in self.fork_db.entries() {
            if (entry.block_num - 1 == height && entry.previous_id != anchor)
                || stale.contains(&entry.previous_id)
            {
                stale.insert(entry.block_id);
            } else {
                self.payload_bytes += entry.raw_signed_block.len() as u64;
            }
        }
        for id in stale {
            self.fork_db.remove(&id);
        }
    }

    fn over_budget(&self) -> bool {
        self.fork_db.len() > DEFAULT_MAX_REVERSIBLE_BLOCKS as usize
            || self.payload_bytes > DEFAULT_MAX_REVERSIBLE_RESIDENT_BYTES
    }

    fn trim_side_branches(&mut self) -> Result<()> {
        if self.over_budget() {
            // Evict from the leaves down so retained blocks can always be replayed.
            // Side-fork churn cannot crowd out a canonical extension.
            let mut side: Vec<_> = self
                .fork_db
                .entries()
                .filter_map(|entry| {
                    let selected = self
                        .at(entry.block_num)
                        .is_some_and(|h| h.block_id() == entry.block_id);
                    (!selected).then_some((entry.block_id, entry.raw_signed_block.len()))
                })
                .collect();
            while self.over_budget() {
                let (id, len) = side
                    .pop()
                    .context("legacy canonical branch exceeds reversible limits")?;
                self.payload_bytes -= len as u64;
                self.fork_db.remove(&id);
            }
        }
        Ok(())
    }

    fn tip(&self) -> &LegacyReplayState {
        self.path.back().expect("durable anchor")
    }

    fn at(&self, height: u32) -> Option<&LegacyReplayState> {
        self.path.get(height.checked_sub(self.lib().0)? as usize)
    }

    pub(super) fn head(&self) -> &BlockHeader {
        self.tip().header()
    }

    pub(super) fn id(&self) -> Checksum256 {
        self.tip().block_id()
    }

    pub(super) fn actions_executed(&self) -> u32 {
        self.tip().actions_executed()
    }

    pub(super) fn lib(&self) -> (u32, Checksum256) {
        let root = &self.path[0];
        (root.header().block_num(), root.block_id())
    }

    pub(super) fn state(&self) -> &ChainState<B> {
        &self.state
    }

    pub(super) fn known(&self, id: &Checksum256) -> bool {
        self.lib().1 == *id || self.fork_db.get_by_id(id).is_some()
    }

    pub(super) fn len(&self) -> usize {
        self.fork_db.len()
    }

    pub(super) fn ids(&self) -> impl Iterator<Item = Checksum256> + '_ {
        self.fork_db.entries().map(|e| e.block_id)
    }

    pub(super) fn canonical(&self, height: u32) -> Option<&ForkDbEntry> {
        self.fork_db.get_by_id(&self.at(height)?.block_id())
    }

    pub(super) fn flush(&mut self) -> Result<()> {
        ensure!(
            !self.failed,
            "legacy follower requires restart after storage failure"
        );
        self.failed = true;
        self.state.sync_backend()?;
        self.fork_db.persist()?;
        self.pending_persist = 0;
        self.failed = false;
        Ok(())
    }

    pub(super) fn failed(&self) -> bool {
        self.failed
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use antelope_chain::{EOSIO_ACCOUNT, build_onblock_transaction, wire_pubkey_to_state};
    use antelope_crypto::{
        LegacyMerkle, MerkleTree, PrivateKey, format_ecdsa_public_key, sha256, sha256_pair,
    };
    use antelope_primitives::{
        ActionReceipt, BlockSlot, Extension, FinalityExtension, LegacyProducerKey,
        LegacyProducerSchedule, SignedBlockHeader, VarUint32,
    };
    use antelope_state::{MemBackend, ReversibleLimits, types as storage};
    use antelope_wasm_frontend::WasmConfig;

    use super::*;
    use crate::block_log_spring::SpringGenesisState;
    use crate::genesis::{resolve_legacy_spring_genesis, seed_legacy_genesis_chain_state};

    type Follower = LegacyFollower<Arc<MemBackend>>;

    // Empty, signed blocks still execute eosio::onblock. Build its exact receipt and the
    // full legacy Merkle tree independently of the follower's incremental checkpoint.
    #[derive(Clone)]
    struct Branch {
        key: Arc<PrivateKey>,
        schedule: LegacyProducerSchedule,
        pending: Checksum256,
        history: Vec<Checksum256>,
        parent: BlockHeader,
        round: u32,
    }

    impl Branch {
        fn sign(&self, header: BlockHeader) -> Result<SignedBlock> {
            let root = LegacyMerkle.root(&self.history);
            let digest = sha256_pair(&sha256_pair(&header.digest()?, &root), &self.pending);
            Ok(SignedBlock {
                signed_header: SignedBlockHeader {
                    producer_signature: self.key.sign_digest(&digest)?,
                    header,
                },
                transactions: vec![],
                block_extensions: vec![],
            })
        }

        fn next(&mut self, slot: u32, confirmed: u16) -> Result<SignedBlock> {
            let previous = self.parent.block_id()?;
            let trx = build_onblock_transaction(&self.parent, false, 0, &previous)?;
            let sequence = self.history.len() as u64;
            let receipt = ActionReceipt {
                receiver: EOSIO_ACCOUNT,
                act_digest: trx.actions[0].digest_legacy()?,
                global_sequence: sequence,
                recv_sequence: sequence,
                auth_sequence: [(EOSIO_ACCOUNT, sequence)].into(),
                code_sequence: VarUint32(0),
                abi_sequence: VarUint32(0),
            };
            let mut header = BlockHeader {
                timestamp: BlockSlot(slot),
                producer: EOSIO_ACCOUNT,
                previous,
                confirmed,
                action_mroot: receipt.digest_legacy()?,
                ..Default::default()
            };
            if header.block_num() == 3 {
                header.new_producers = Some(self.schedule.clone());
                self.pending = sha256(&self.schedule.to_fc_bytes()?);
            } else if header.block_num() > 4 {
                header.schedule_version = 1;
                header.producer =
                    self.schedule.producers[(slot / self.round % 3) as usize].producer_name;
            }
            let block = self.sign(header.clone())?;
            self.history.push(header.block_id()?);
            self.parent = header;
            Ok(block)
        }
    }

    struct Fixture {
        spec: ChainSpec,
        backend: Arc<MemBackend>,
        dir: tempfile::TempDir,
        log: BlockLog,
        base: Branch,
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let key = Arc::new(PrivateKey::from_k1_bytes([7; 32])?);
            let mut spec =
                ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
            let spring = SpringGenesisState {
                initial_timestamp_us: 1_735_689_600_000_000,
                initial_key: key.public_key(),
                initial_configuration: Default::default(),
            };
            spec.network.chain_id = spring.compute_chain_id()?;
            let json = serde_json::json!({
                "initial_timestamp": "2025-01-01T00:00:00.000",
                "initial_key": format_ecdsa_public_key(&spring.initial_key)?,
                "initial_configuration": {}
            });
            let genesis = resolve_legacy_spring_genesis(&json.to_string(), &spec, None)?;
            let backend = Arc::new(MemBackend::new());
            let mut state =
                ChainState::with_backend(Arc::clone(&backend), ReversibleLimits::default());
            seed_legacy_genesis_chain_state(&mut state, &spec, &genesis)?;

            // Seed a proposal, then let the normal replay path announce it in #3 and
            // promote it in #4. The trusted anchor (#4) is ahead of its own DPoS LIB (#3).
            let schedule = LegacyProducerSchedule {
                version: 1,
                producers: ["alice", "bob", "carol"]
                    .map(|name| LegacyProducerKey {
                        producer_name: name.parse().unwrap(),
                        block_signing_key: key.public_key(),
                    })
                    .into(),
            };
            let mut gp = state.get_global_property()?.unwrap();
            gp.proposed_schedule_block_num = Some(2);
            gp.proposed_schedule = storage::ProducerAuthoritySchedule {
                version: 1,
                producers: schedule
                    .producers
                    .iter()
                    .map(|p| storage::ProducerAuthority {
                        producer_name: p.producer_name.as_u64(),
                        authority: storage::BlockSigningAuthority::V0 {
                            threshold: 1,
                            keys: vec![storage::KeyWeight {
                                key: wire_pubkey_to_state(&p.block_signing_key),
                                weight: 1,
                            }],
                        },
                    })
                    .collect(),
            };
            state.put_global_property(&gp)?;
            let mut replay = LegacyReplayState::from_genesis(
                spec.clone(),
                genesis.header.timestamp,
                key.public_key(),
            )?;
            let mut base = Branch {
                key,
                schedule,
                pending: genesis.pending_schedule_hash,
                history: vec![genesis.genesis_block_id],
                parent: genesis.header,
                round: spec.timing.blocks_per_round,
            };
            let mut executor =
                LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)?;
            for slot in 1..=3 {
                replay = replay.apply_block(&mut state, &mut executor, &base.next(slot, 0)?)?;
            }
            state.commit_irreversible_with_sync(4, true)?;
            let dir = tempfile::tempdir()?;
            let log = BlockLog::open(dir.path().join("blocks"))?;
            Ok(Self {
                spec,
                backend,
                dir,
                log,
                base,
            })
        }

        fn open(&mut self) -> Result<Follower> {
            Follower::open(
                ChainState::with_backend(Arc::clone(&self.backend), ReversibleLimits::default()),
                self.spec.clone(),
                ExecutionTier::Wasmi,
                None,
                ForkDbStore::open(self.dir.path().join("fork_db.dat"))?,
                &mut self.log,
                &mut |log, entry, last| {
                    log.append_raw_with_sync(
                        entry.block_num,
                        entry.block_id,
                        &entry.raw_signed_block,
                        last,
                    )?;
                    Ok(())
                },
            )
        }
    }

    fn reversible(follower: &mut Follower, block: &SignedBlock) -> Result<bool> {
        follower.push(block, &block.to_fc_bytes()?, &mut |_, _| {
            panic!("unexpected LIB")
        })
    }

    #[test]
    fn shorter_fork_wins_by_votes_after_invalid_switch_and_restart() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let mut stalled = fixture.base.clone();
        let mut voting = fixture.base.clone();
        let round = voting.round;
        // Bob alone can extend his branch but cannot advance either confirmation stage.
        for slot in round..round + 7 {
            assert!(reversible(&mut follower, &stalled.next(slot, 0)?)?);
        }
        let old = follower.id();
        let image = follower.state().get_block_state_raw()?;
        let first = voting.next(round + 8, 1)?;
        let second = voting.next(2 * round, 2)?;
        assert!(!reversible(&mut follower, &first)?);
        assert!(!reversible(&mut follower, &second)?);
        assert_eq!(follower.id(), old);
        assert_eq!(follower.state().get_checkpoint()?.unwrap().block_id, old.0);

        // Valid signature and vote, wrong executed action root. Validation must reach
        // execution on the side fork, then undo it and replay the old seven-block path.
        let third = voting.clone().next(3 * round, 3)?;
        let mut bad_header = third.signed_header.header.clone();
        bad_header.action_mroot = Checksum256::ZERO;
        let invalid = voting.sign(bad_header)?;
        let err = reversible(&mut follower, &invalid).unwrap_err();
        assert!(err.to_string().contains("legacy action root"), "{err:#}");
        assert!(!follower.failed());
        assert!(!follower.known(&invalid.block_id()?));
        assert_eq!(follower.state().get_block_state_raw()?, image);
        assert_eq!(follower.id(), old);
        follower.flush()?;
        drop(follower);

        let mut follower = fixture.open()?;
        assert_eq!(follower.id(), old);
        assert!(follower.known(&second.block_id()?));
        // Height 7 with DPoS LIB 4 beats height 11 with DPoS LIB 3, even though
        // *both* are at or below the trusted database floor.
        assert!(reversible(&mut follower, &voting.next(3 * round, 3)?)?);
        assert_eq!(follower.id(), third.block_id()?);
        assert_eq!(follower.canonical(5).unwrap().block_id, first.block_id()?);
        assert_eq!(follower.actions_executed(), 1);
        assert!(reversible(&mut follower, &voting.next(4 * round, 2)?)?);
        assert!(reversible(&mut follower, &voting.next(5 * round, 2)?)?);
        let tenth = voting.next(6 * round, 2)?;
        let raw = tenth.to_fc_bytes()?;
        assert!(follower.push(&tenth, &raw, &mut |entry, last| {
            assert!(last);
            assert_eq!(entry.block_id, first.block_id()?);
            fixture
                .log
                .append_raw(entry.block_num, entry.block_id, &entry.raw_signed_block)?;
            Ok(())
        })?);
        assert_eq!(follower.lib(), (5, first.block_id()?));
        assert!(!follower.known(&old));
        assert_eq!(
            follower
                .state()
                .get_finalized_checkpoint()?
                .unwrap()
                .block_id,
            first.block_id()?.0
        );
        follower.flush()?;
        drop(follower);
        let recovered = fixture.open()?;
        assert_eq!(recovered.id(), tenth.block_id()?);
        assert_eq!(recovered.lib(), (5, first.block_id()?));
        Ok(())
    }

    #[test]
    fn failed_log_barrier_stops_writer_and_durable_log_wins_on_restart() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let mut branch = fixture.base.clone();
        let round = branch.round;
        let first = branch.next(round, 1)?;
        reversible(&mut follower, &first)?;
        for (producer_round, confirmed) in [(2, 2), (3, 3), (4, 2), (5, 2)] {
            reversible(
                &mut follower,
                &branch.next(producer_round * round, confirmed)?,
            )?;
        }
        follower.flush()?;
        let old = follower.id();
        let tenth = branch.next(6 * round, 2)?;
        let err = follower
            .push(&tenth, &tenth.to_fc_bytes()?, &mut |entry, _| {
                fixture
                    .log
                    .append_raw(entry.block_num, entry.block_id, &entry.raw_signed_block)?;
                anyhow::bail!("failure after log append")
            })
            .unwrap_err();
        assert!(err.to_string().contains("failure after log append"));
        assert!(follower.failed());
        assert!(reversible(&mut follower, &tenth).is_err());
        assert_eq!(
            follower
                .state()
                .get_finalized_checkpoint()?
                .unwrap()
                .block_num,
            4
        );
        drop(follower);
        // The persisted tree contains an abandoned #6 but not its losing #5 parent.
        // The log's #5 now fixes the branch independently of the replayed DPoS votes.
        let mut stale = fixture.base.clone();
        stale.next(round + 1, 1)?;
        let detached = stale.next(2 * round, 2)?;
        let mut store = ForkDbStore::open(fixture.dir.path().join("fork_db.dat"))?;
        store.insert(ForkDbEntry {
            block_num: 6,
            block_id: detached.block_id()?,
            previous_id: detached.signed_header.header.previous,
            raw_signed_block: detached.to_fc_bytes()?,
        })?;
        store.persist()?;
        let mut recovered = fixture.open()?;
        assert_eq!(recovered.lib(), (5, first.block_id()?));
        assert_eq!(recovered.id(), old);
        assert!(!recovered.known(&detached.block_id()?));
        assert!(reversible(&mut recovered, &tenth)?);
        Ok(())
    }

    #[test]
    fn tied_votes_and_height_use_id_and_replay_rejects_corrupt_loser() -> Result<()> {
        let mut fixture = Fixture::new()?;
        let mut follower = fixture.open()?;
        let round = fixture.base.round;
        let a = fixture.base.clone().next(round, 1)?;
        let b = fixture.base.clone().next(round + 1, 1)?;
        let (low, high) = if a.block_id()? < b.block_id()? {
            (a, b)
        } else {
            (b, a)
        };
        assert!(reversible(&mut follower, &low)?);
        assert!(reversible(&mut follower, &high)?);
        assert_eq!(follower.id(), high.block_id()?);
        assert!(follower.known(&low.block_id()?));
        let mut transition = fixture.base.next(round + 2, 1)?;
        transition
            .signed_header
            .header
            .header_extensions
            .push(Extension {
                kind: FinalityExtension::EXTENSION_ID,
                data: vec![],
            });
        let err = reversible(&mut follower, &transition).unwrap_err();
        assert!(err.to_string().contains("transition or Savanna"));
        assert_eq!(follower.id(), high.block_id()?);
        follower.flush()?;
        drop(follower);

        // Recompute a valid fork_db CRC with a forged signature, keeping the block ID
        // and parent metadata intact. A valid winning sibling must not mask this error.
        let mut store = ForkDbStore::open(fixture.dir.path().join("fork_db.dat"))?;
        let mut forged = low;
        forged.signed_header.producer_signature = high.signed_header.producer_signature;
        store.insert(ForkDbEntry {
            block_num: forged.block_num(),
            block_id: forged.block_id()?,
            previous_id: forged.signed_header.header.previous,
            raw_signed_block: forged.to_fc_bytes()?,
        })?;
        store.persist()?;
        assert!(fixture.open().is_err());
        Ok(())
    }
}

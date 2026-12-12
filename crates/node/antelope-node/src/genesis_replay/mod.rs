//! Replay original Spring genesis through a finalized proper Savanna block. Consensus
//! and the ordinary writer agree on the checkpoint ID before the writer consumes its tail.

pub(crate) mod archive;
mod engine;
mod history;
mod peers;

use crate::{
    block_log::{BlockLog, BlockLogConfig},
    config::NodeStorageConfig,
    genesis::LegacySpringGenesisState,
    node_runtime::NodeRuntimeConfig,
    ship_server::{BlockPosition, ShipArchive},
};
use antelope_primitives::{
    Checksum256, FcDecode, FcEncode, SignedBlock, SignedBlockHeader, WireSignature,
};
use anyhow::{Context, Result, ensure};
use archive::GenesisReplayArchive;
use std::path::Path;
use tempfile::TempDir;

/// Inputs for regenerating a single native-v2 SHiP stride from a finalized block log.
pub struct ShipBackfillOptions {
    pub spec: antelope_primitives::ChainSpec,
    pub genesis: LegacySpringGenesisState,
    pub blocks_dir: std::path::PathBuf,
    pub blocks_retained_dir: Option<std::path::PathBuf>,
    pub ship_dir: std::path::PathBuf,
    pub stop_block: u32,
    pub engine: antelope_chain::exec::ExecutionTier,
    pub trace_debug_mode: bool,
}

/// Verify and execute blocks #1 through the inclusive stop block, with no network or node state.
/// The input must be a finalized block log. The fresh output contains a sealed native-v2 pair.
pub fn backfill_ship(options: ShipBackfillOptions) -> Result<()> {
    std::thread::Builder::new()
        .name("ship-backfill".into())
        .stack_size(crate::exec_stack::execution_thread_stack_bytes_for(None))
        .spawn(move || run_ship_backfill(options))
        .context("starting SHiP backfill execution thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("SHiP backfill execution thread panicked"))?
}

fn run_ship_backfill(options: ShipBackfillOptions) -> Result<()> {
    use crate::ship_store::{
        ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat, ShipStreamMask,
    };

    let ShipBackfillOptions {
        spec,
        genesis,
        blocks_dir,
        blocks_retained_dir,
        ship_dir,
        stop_block,
        engine,
        trace_debug_mode,
    } = options;
    ensure!(
        stop_block > 0,
        "SHiP backfill stop block must be at least #1"
    );
    archive::ensure_archive_separate(&blocks_dir, blocks_retained_dir.as_deref(), &ship_dir)?;
    let blocks = BlockLog::open_with_config(
        &blocks_dir,
        BlockLogConfig::default()
            .with_retained_dir(blocks_retained_dir)
            .with_read_only(true),
    )
    .with_context(|| format!("opening finalized block log at {}", blocks_dir.display()))?;
    ensure!(
        blocks.first_block_num() == Some(1)
            && blocks.last_block_num().is_some_and(|n| n >= stop_block),
        "finalized block log must cover #1 through #{stop_block}"
    );
    let raw = genesis_block(&genesis).to_fc_bytes()?;
    ensure!(
        blocks.get_raw_block_by_num(1)?.as_deref() == Some(raw.as_slice()),
        "archive block #1 differs from the specified genesis"
    );

    let mut engine = engine::Engine::new(&spec, &genesis, engine)?;
    std::fs::create_dir(&ship_dir).with_context(|| {
        format!(
            "creating fresh SHiP output directory {}",
            ship_dir.display()
        )
    })?;
    let streams = ShipStreamMask::ALL;
    let store = ShipDiskStore::open_with_options(
        &ship_dir,
        ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            stride: stop_block,
            sync_on_append: false,
            chain_id: Some(genesis.chain_id),
            streams,
            ..Default::default()
        },
    )?;
    let mut ship = history::ReplayShipWriter::for_backfill(store, streams, trace_debug_mode);
    let mut parent = genesis.genesis_block_id;
    ship.write_genesis(&engine, &raw, parent)?;
    for height in 2..=stop_block {
        let raw = blocks
            .get_raw_block_by_num(height)?
            .with_context(|| format!("finalized block log is missing block #{height}"))?;
        let (id, block, effects) = verify(&mut engine, &raw, height, parent, ship.emit_deltas)
            .with_context(|| format!("executing finalized block #{height} for SHiP backfill"))?;
        ship.stage(&spec, &raw, &block, id, effects)?;
        // Every source record comes from the finalized block log, including the last
        // requested block. This seals the stride without executing a block beyond it.
        ship.flush_through(BlockPosition {
            block_num: height,
            block_id: id,
        })?;
        parent = id;
        if height.is_multiple_of(1000) {
            tracing::info!(height, stop_block, "backfilling SHiP");
        }
    }
    ship.finish(stop_block)?;
    for ext in ["zseg", "zidx"] {
        let segment = ship_dir
            .join("retained")
            .join(format!("ship-1-{stop_block}.{ext}"));
        ensure!(
            segment.is_file(),
            "backfill did not produce {}",
            segment.display()
        );
    }
    Ok(())
}

pub(crate) struct ReplayTail {
    // Own the temporary directory for as long as its files are open.
    journal: BlockLog,
    _dir: TempDir,
    pub archive: Option<GenesisReplayArchive>,
}

impl ReplayTail {
    pub fn last(&self) -> u32 {
        self.journal
            .last_block_num()
            .unwrap_or(0)
            .max(self.archive.as_ref().map_or(0, |a| a.last_block_num()))
    }

    pub fn read(&self, height: u32) -> Result<Vec<u8>> {
        if let Some(raw) = self.journal.get_raw_block_by_num(height)? {
            return Ok(raw);
        }
        self.archive
            .as_ref()
            .context("missing genesis replay tail")?
            .read_raw(height)
    }
}

pub(crate) struct Prepared {
    pub height: u32,
    pub id: Checksum256,
    pub snapshot: Vec<u8>,
    pub tail: ReplayTail,
    pub ship: Option<ShipArchive>,
}

impl Prepared {
    /// Verify the retained part of an earlier publication, then durably append the
    /// remaining replayed prefix before importing its database checkpoint.
    pub fn publish_prefix(&self, dir: &Path, cfg: BlockLogConfig) -> Result<()> {
        let mut out = BlockLog::open_with_config(dir, cfg)?;
        let last = out.last_block_num().unwrap_or(0);
        let mut overlaps = false;
        for (first, end) in out.retained_ranges().into_iter().flatten() {
            ensure!(
                first > 0 && first <= end,
                "invalid retained genesis output range #{first} through #{end}"
            );
            for height in first..=end.min(self.height) {
                let stored = out.get_raw_block_by_num(height)?.with_context(|| {
                    format!("existing genesis output is missing retained block #{height}")
                })?;
                ensure!(
                    stored == self.tail.read(height)?,
                    "existing block history disagrees with genesis replay at #{height}"
                );
                overlaps = true;
            }
        }
        ensure!(
            last == 0 || overlaps,
            "existing genesis output does not overlap replay through #{}",
            self.height
        );
        for height in (last..self.height).map(|height| height + 1) {
            let raw = self.tail.read(height)?;
            let block = SignedBlock::from_fc_bytes_exact(&raw, "genesis replay block")?;
            out.append_raw_with_sync(height, block.block_id()?, &raw, false)?;
        }
        out.sync_all()?;
        Ok(())
    }
}

pub(crate) fn open_archive(
    storage: &NodeStorageConfig,
    genesis: &LegacySpringGenesisState,
) -> Result<Option<GenesisReplayArchive>> {
    storage
        .genesis_archive_source()?
        .map(|p| {
            GenesisReplayArchive::open(p, storage.blocks_spring_retained_dir.as_deref(), genesis)
        })
        .transpose()
}

pub(crate) async fn prepare(
    cfg: &NodeRuntimeConfig,
    storage: &NodeStorageConfig,
    genesis: LegacySpringGenesisState,
    archive: Option<GenesisReplayArchive>,
) -> Result<Prepared> {
    let rt = tokio::runtime::Handle::current();
    let (done, result) = tokio::sync::oneshot::channel();
    let cfg = cfg.clone();
    let storage = storage.clone();
    // WASM execution uses the same stack sizing as the ordinary chain writer.
    std::thread::Builder::new()
        .name("genesis-replay".into())
        .stack_size(crate::exec_stack::execution_thread_stack_bytes_for(None))
        .spawn(move || {
            let replay = rt.block_on(replay(&cfg, &storage, &genesis, archive, &done));
            let _ = done.send(replay);
        })
        .context("starting genesis execution thread")?;
    result.await.context("genesis replay thread exited")?
}

async fn replay(
    cfg: &NodeRuntimeConfig,
    storage: &NodeStorageConfig,
    genesis: &LegacySpringGenesisState,
    archive: Option<GenesisReplayArchive>,
    done: &tokio::sync::oneshot::Sender<Result<Prepared>>,
) -> Result<Prepared> {
    let dir = tempfile::tempdir()?;
    let mut journal = BlockLog::open(dir.path())?;
    let raw_genesis = genesis_block(genesis).to_fc_bytes()?;
    let mut parent = genesis.genesis_block_id;
    journal.append_raw_with_sync(1, parent, &raw_genesis, false)?;
    let mut engine = engine::Engine::new(&cfg.spec, genesis, cfg.engine)?;
    let mut ship = history::ReplayShipWriter::for_runtime(cfg, storage)?;
    if let Some(ship) = &mut ship {
        ship.write_genesis(&engine, &raw_genesis, parent)?;
    }
    let emit_deltas = ship.as_ref().is_some_and(|ship| ship.emit_deltas);
    let minimum = storage
        .blocks_hybrid_cutoff_block
        .max(
            ship.as_ref()
                .and_then(history::ReplayShipWriter::hybrid_cutoff),
        )
        .unwrap_or(1);
    let mut peers = None;
    let mut height = 2u32;
    loop {
        ensure!(!done.is_closed(), "genesis replay cancelled");
        let (bytes, (id, block, effects)) = if let Some(a) =
            archive.as_ref().filter(|a| height <= a.last_block_num())
        {
            let raw = a.read_raw(height)?;
            let verified = verify(&mut engine, &raw, height, parent, emit_deltas)
                .with_context(|| format!("executing archived block #{height}"))?;
            (raw, verified)
        } else {
            ensure!(
                !storage.genesis_peer_requires_tls,
                "encrypted-only genesis P2P is unavailable; supply a read-only Spring block log"
            );
            let peer =
                match &mut peers {
                    Some(peer) => peer,
                    None => peers.insert(peers::PeerBlocks::new(cfg).with_context(|| {
                        format!("no source for genesis replay at block #{height}")
                    })?),
                };
            let raw = peer.next(height, parent).await?;
            match verify(&mut engine, &raw, height, parent, emit_deltas) {
                Ok(verified) => (raw, verified),
                Err(err) if engine.handoff_failed() => {
                    return Err(err).with_context(|| format!("Savanna handoff at block #{height}"));
                }
                Err(err) => {
                    tracing::warn!(peer=?peer.current_peer(), height, error=%err, "peer block rejected during genesis replay");
                    peer.reject_current(&err);
                    continue;
                }
            }
        };
        journal.append_raw_with_sync(height, id, &bytes, false)?;
        if let Some(ship) = &mut ship {
            ship.stage(&cfg.spec, &bytes, &block, id, effects)?;
            let lib = engine.lib().max(1);
            let lib_id = journal
                .get_block_id_by_num(lib)?
                .context("missing verified LIB")?;
            ship.flush_through(BlockPosition {
                block_num: lib,
                block_id: lib_id,
            })?;
        }
        if let Some((lib, id, snapshot)) = engine.checkpoint(minimum)? {
            let ship = ship.map(|ship| ship.finish(lib)).transpose()?.flatten();
            tracing::info!(height, lib, %id, "verified genesis replay handoff");
            return Ok(Prepared {
                height: lib,
                id,
                snapshot,
                ship,
                tail: ReplayTail {
                    journal,
                    _dir: dir,
                    archive,
                },
            });
        }
        if height.is_multiple_of(1000) {
            tracing::info!(height, %id, "replaying genesis");
        }
        parent = id;
        height = height
            .checked_add(1)
            .context("genesis replay height overflow")?;
    }
}

fn verify(
    engine: &mut engine::Engine,
    bytes: &[u8],
    height: u32,
    parent: Checksum256,
    emit_deltas: bool,
) -> Result<(Checksum256, SignedBlock, engine::BlockHistory)> {
    let block = SignedBlock::from_fc_bytes_exact(bytes, "genesis replay block")?;
    ensure!(
        block.block_num() == height && block.signed_header.header.previous == parent,
        "unlinked block at #{height}"
    );
    let id = block.block_id()?;
    let effects = engine.apply(&block, emit_deltas)?;
    Ok((id, block, effects))
}

fn genesis_block(genesis: &LegacySpringGenesisState) -> SignedBlock {
    SignedBlock {
        signed_header: SignedBlockHeader {
            header: genesis.header.clone(),
            producer_signature: WireSignature::K1([0; 65]),
        },
        transactions: vec![],
        block_extensions: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_primitives::FcReader;

    #[test]
    fn ship_backfill_replaces_first_native_v2_segment() -> Result<()> {
        use crate::{
            genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis},
            ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat, ShipStreamMask},
        };
        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let root = tempfile::tempdir()?;
        let spring = root.path().join("spring");
        std::fs::create_dir(&spring)?;
        archive::write_alcor_fixture_archive(&spring, &genesis, 100)?;
        let source = GenesisReplayArchive::open(&spring, None, &genesis)?;
        let native = root.path().join("blocks");
        {
            let mut log =
                BlockLog::open_with_config(&native, BlockLogConfig::native_v2().with_stride(90))?;
            for height in source.range() {
                let raw = source.read_raw(height)?;
                let id = SignedBlock::from_fc_bytes_exact(&raw, "Alcor fixture")?.block_id()?;
                log.append_raw_with_sync(height, id, &raw, false)?;
            }
            log.sync_all()?;
        }
        let backfill = |dir: &str, stop_block| {
            let ship_dir = root.path().join(dir);
            backfill_ship(ShipBackfillOptions {
                spec: spec.clone(),
                genesis: resolve_legacy_spring_genesis(
                    ALCOR_TESTNET_LEGACY_GENESIS_JSON,
                    &spec,
                    None,
                )?,
                blocks_dir: native.clone(),
                blocks_retained_dir: None,
                ship_dir: ship_dir.clone(),
                stop_block,
                engine: antelope_chain::exec::ExecutionTier::Wasmi,
                trace_debug_mode: false,
            })?;
            Ok::<_, anyhow::Error>(ship_dir)
        };
        let first = backfill("first", 90)?;
        let all = backfill("all", 100)?;
        let expected = ShipDiskStore::open(&all)?;
        let live = root.path().join("live");
        let options = ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            stride: 10,
            chain_id: Some(genesis.chain_id),
            streams: ShipStreamMask::ALL,
            ..Default::default()
        };
        {
            let mut ship = ShipDiskStore::open_with_options(&live, options.clone())?;
            for n in 86..=100 {
                let record = expected.get_block(n)?.unwrap();
                ship.replace_or_append_with_lib(
                    &record,
                    BlockPosition {
                        block_num: n,
                        block_id: record.block_id,
                    },
                )?;
            }
            ship.sync_all()?;
            assert_eq!(ship.first_block_num(), Some(86));
        }
        let live_segments = live.join("retained");
        for ext in ["zseg", "zidx"] {
            assert!(live_segments.join(format!("ship-91-100.{ext}")).is_file());
            std::fs::rename(
                live_segments.join(format!("ship-86-90.{ext}")),
                root.path().join(format!("ship-86-90.{ext}")),
            )?;
            std::fs::rename(
                first.join("retained").join(format!("ship-1-90.{ext}")),
                live_segments.join(format!("ship-1-90.{ext}")),
            )?;
        }
        let ship = ShipDiskStore::open_with_options(&live, options)?;
        assert_eq!((ship.begin_block(), ship.end_block()), (1, 101));
        assert_eq!(ship.block_count(), 100);
        for n in 1..=100 {
            let actual = ship
                .get_block(n)?
                .with_context(|| format!("missing swapped SHiP block #{n}"))?;
            let want = expected.get_block(n)?.unwrap();
            assert_eq!(actual.block_id, want.block_id);
            assert_eq!(actual.prev_block_id, want.prev_block_id);
            assert_eq!(actual.raw_block, want.raw_block);
            assert!(actual.traces.is_some());
            assert_eq!(actual.traces, want.traces);
            assert_eq!(actual.deltas, want.deltas);
            assert_eq!(actual.finality_data, want.finality_data);
        }
        Ok(())
    }

    fn prepared_prefix(height: u32) -> Result<Prepared> {
        let dir = tempfile::tempdir()?;
        let mut journal = BlockLog::open(dir.path())?;
        let bytes = include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        );
        let mut reader = FcReader::new(bytes);
        for height in 1..=17 {
            let start = reader.position();
            let block = SignedBlock::fc_decode(&mut reader)?;
            assert_eq!(block.block_num(), height);
            journal.append_raw_with_sync(
                height,
                block.block_id()?,
                &bytes[start..reader.position()],
                false,
            )?;
        }
        Ok(Prepared {
            height,
            id: journal.get_block_id_by_num(height)?.unwrap(),
            snapshot: Vec::new(),
            ship: None,
            tail: ReplayTail {
                journal,
                _dir: dir,
                archive: None,
            },
        })
    }

    #[test]
    fn interrupted_prefix_publication_reuses_the_retained_native_v2_overlap() -> Result<()> {
        let mut prepared = prepared_prefix(9)?;
        let output = tempfile::tempdir()?;
        let config = BlockLogConfig::native_v2()
            .with_frame_blocks(2)
            .with_stride(4)
            .with_max_retained_files(Some(1));
        prepared.publish_prefix(output.path(), config.clone())?;
        {
            let partial = BlockLog::open_with_config(output.path(), config.clone())?;
            assert_eq!(partial.first_block_num(), Some(5));
            assert_eq!(partial.last_block_num(), Some(9));
        }

        prepared.height = 13;
        prepared.id = prepared.tail.journal.get_block_id_by_num(13)?.unwrap();
        prepared.publish_prefix(output.path(), config.clone())?;
        prepared.publish_prefix(output.path(), config.clone())?;
        {
            let recovered = BlockLog::open_with_config(output.path(), config.clone())?;
            assert_eq!(recovered.first_block_num(), Some(9));
            assert_eq!(recovered.last_block_num(), Some(13));
            for height in 9..=13 {
                assert_eq!(
                    recovered.get_raw_block_by_num(height)?.unwrap(),
                    prepared.tail.read(height)?
                );
            }
        }
        prepared.height = 8;
        assert!(
            prepared
                .publish_prefix(output.path(), config.clone())
                .is_err()
        );

        // Same header ID, different signed bytes in the overlap. Reject before writing #10.
        let mismatch = tempfile::tempdir()?;
        {
            let mut partial = BlockLog::open_with_config(mismatch.path(), config.clone())?;
            for height in 5..=9 {
                let mut block =
                    SignedBlock::from_fc_bytes_exact(&prepared.tail.read(height)?, "fixture")?;
                if height == 8 {
                    block.signed_header.producer_signature = WireSignature::K1([0; 65]);
                }
                partial.append_raw_with_sync(
                    height,
                    block.block_id()?,
                    &block.to_fc_bytes()?,
                    true,
                )?;
            }
        }
        prepared.height = 13;
        let err = prepared
            .publish_prefix(mismatch.path(), config.clone())
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("disagrees with genesis replay at #8"),
            "{err:#}"
        );
        assert_eq!(
            BlockLog::open_with_config(mismatch.path(), config)?.last_block_num(),
            Some(9)
        );
        Ok(())
    }

    #[test]
    fn hybrid_retry_verifies_the_spring_prefix_and_retained_native_suffix() -> Result<()> {
        use crate::genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis};

        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let spring = tempfile::tempdir()?;
        archive::write_alcor_fixture_archive(spring.path(), &genesis, 17)?;
        let cfg = BlockLogConfig::hybrid(spring.path())
            .with_chain_id(genesis.chain_id)
            .with_hybrid_cutoff_block(4)
            .with_frame_blocks(2)
            .with_stride(4)
            .with_max_retained_files(Some(1));
        let output = tempfile::tempdir()?;
        let mut prepared = prepared_prefix(13)?;
        prepared.publish_prefix(output.path(), cfg.clone())?;
        {
            let before = BlockLog::open_with_config(output.path(), cfg.clone())?;
            assert_eq!(before.retained_ranges(), [Some((1, 4)), Some((9, 13))]);
            assert!(before.get_raw_block_by_num(8)?.is_none());
        }
        prepared.height = 17;
        prepared.id = prepared.tail.journal.get_block_id_by_num(17)?.unwrap();
        prepared.publish_prefix(output.path(), cfg.clone())?;
        prepared.publish_prefix(output.path(), cfg.clone())?;
        let after = BlockLog::open_with_config(output.path(), cfg)?;
        assert_eq!(after.retained_ranges(), [Some((1, 4)), Some((13, 17))]);
        for height in (1..=4).chain(13..=17) {
            assert_eq!(
                after.get_raw_block_by_num(height)?.unwrap(),
                prepared.tail.read(height)?
            );
        }
        Ok(())
    }
}

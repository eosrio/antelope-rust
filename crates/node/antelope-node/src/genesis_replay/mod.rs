//! Offline SHiP backfill and read-only Spring archive validation for legacy genesis replay.

pub(crate) mod archive;
mod engine;
mod history;

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::{
    block_log::{BlockLog, BlockLogConfig},
    config::NodeStorageConfig,
    disk_guard::{
        DiskGuardConfig, DiskGuardRole, DiskGuardTrip, DiskSpaceProber, OsDiskSpaceProber,
        PeriodicDiskGuard, collect_output_targets,
    },
    genesis::{LegacySpringGenesisState, legacy_genesis_signed_block},
    profile_registry::{ProfileRegistry, ResolvedProfile},
    progress::{ProgressBytes, ProgressKind, ProgressReporter},
    ship_server::BlockPosition,
    ship_store::ShipStreamMask,
};
use antelope_primitives::{Checksum256, FcDecode, FcEncode, PersistedIdentity, SignedBlock};
use anyhow::{Context, Result, ensure};
use archive::GenesisReplayArchive;

/// Inputs for regenerating a single native-v2 SHiP stride from a finalized block log.
pub struct ShipBackfillOptions {
    pub spec: antelope_primitives::ChainSpec,
    pub genesis: LegacySpringGenesisState,
    pub blocks_dir: std::path::PathBuf,
    pub blocks_retained_dir: Option<std::path::PathBuf>,
    pub ship_dir: std::path::PathBuf,
    pub stop_block: u32,
    pub engine: antelope_chain::exec::ExecutionTier,
    pub streams: ShipStreamMask,
    pub trace_debug_mode: bool,
    /// Proactive disk free-space guard thresholds (disabled by default for programmatic callers
    /// and tests; `antelope-node ship backfill` CLI defaults to `98.0%` / `4.0 GiB` / `10s`).
    pub disk_guard: DiskGuardConfig,
}

/// Verify and execute blocks #1 through the inclusive stop block, with no network or node state.
/// The input must be a finalized block log. The fresh output contains a sealed native-v2 pair.
pub fn backfill_ship(options: ShipBackfillOptions) -> Result<()> {
    backfill_ship_with_prober(options, Arc::new(OsDiskSpaceProber))
}

/// Same as [`backfill_ship`] with an injectable [`DiskSpaceProber`] for deterministic testing.
pub fn backfill_ship_with_prober(
    options: ShipBackfillOptions,
    prober: Arc<dyn DiskSpaceProber>,
) -> Result<()> {
    let resolved_profile = ProfileRegistry::builtin_spring_only().resolve_spec(&options.spec)?;
    backfill_ship_with_profile(options, prober, resolved_profile)
}

/// Same as [`backfill_ship_with_prober`] using an explicitly resolved startup [`ResolvedProfile`].
pub fn backfill_ship_with_profile(
    options: ShipBackfillOptions,
    prober: Arc<dyn DiskSpaceProber>,
    resolved_profile: ResolvedProfile,
) -> Result<()> {
    backfill_ship_with_profile_and_progress(
        options,
        prober,
        resolved_profile,
        ProgressReporter::disabled(),
    )
}

/// Same as [`backfill_ship_with_profile`], emitting periodic progress lines through `progress`.
pub fn backfill_ship_with_profile_and_progress(
    options: ShipBackfillOptions,
    prober: Arc<dyn DiskSpaceProber>,
    resolved_profile: ResolvedProfile,
    progress: ProgressReporter,
) -> Result<()> {
    resolved_profile.verify_matches_spec(&options.spec)?;
    let check_interval = options.disk_guard.check_interval();
    let probe_timeout = options.disk_guard.probe_timeout();
    backfill_ship_inner_with_profile(
        options,
        prober,
        resolved_profile,
        check_interval,
        probe_timeout,
        |_| {},
        progress,
    )
}

#[cfg(test)]
fn backfill_ship_inner<F>(
    options: ShipBackfillOptions,
    prober: Arc<dyn DiskSpaceProber>,
    check_interval: Duration,
    probe_timeout: Duration,
    after_block: F,
) -> Result<()>
where
    F: FnMut(&PeriodicDiskGuard) + Send + 'static,
{
    let resolved_profile = ProfileRegistry::builtin_spring_only().resolve_spec(&options.spec)?;
    backfill_ship_inner_with_profile(
        options,
        prober,
        resolved_profile,
        check_interval,
        probe_timeout,
        after_block,
        ProgressReporter::disabled(),
    )
}

fn backfill_ship_inner_with_profile<F>(
    options: ShipBackfillOptions,
    prober: Arc<dyn DiskSpaceProber>,
    resolved_profile: ResolvedProfile,
    check_interval: Duration,
    probe_timeout: Duration,
    after_block: F,
    progress: ProgressReporter,
) -> Result<()>
where
    F: FnMut(&PeriodicDiskGuard) + Send + 'static,
{
    std::thread::Builder::new()
        .name("ship-backfill".into())
        .stack_size(crate::exec_stack::execution_thread_stack_bytes_for(None))
        .spawn(move || {
            run_ship_backfill(
                options,
                prober,
                resolved_profile,
                check_interval,
                probe_timeout,
                after_block,
                progress,
            )
        })
        .context("starting SHiP backfill execution thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("SHiP backfill execution thread panicked"))?
}

fn mid_run_backfill_disk_error(trip: DiskGuardTrip, ship_dir: &std::path::Path) -> anyhow::Error {
    anyhow::anyhow!(
        "{trip}; SHiP backfill output directory {} is incomplete and unsealed — delete it before retrying and do not point a node at it",
        ship_dir.display()
    )
}

fn run_ship_backfill<F>(
    options: ShipBackfillOptions,
    prober: Arc<dyn DiskSpaceProber>,
    resolved_profile: ResolvedProfile,
    check_interval: Duration,
    probe_timeout: Duration,
    mut after_block: F,
    mut progress: ProgressReporter,
) -> Result<()>
where
    F: FnMut(&PeriodicDiskGuard),
{
    use crate::ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat};

    let ShipBackfillOptions {
        spec,
        genesis,
        blocks_dir,
        blocks_retained_dir,
        ship_dir,
        stop_block,
        engine,
        streams,
        trace_debug_mode,
        disk_guard: disk_guard_cfg,
    } = options;
    resolved_profile.verify_matches_spec(&spec)?;
    disk_guard_cfg.validate()?;
    ensure!(
        stop_block > 0,
        "SHiP backfill stop block must be at least #1"
    );
    archive::ensure_archive_separate(&blocks_dir, blocks_retained_dir.as_deref(), &ship_dir)?;
    let disk_targets = collect_output_targets(&[(DiskGuardRole::Ship, ship_dir.as_path())]);
    let disk_guard = PeriodicDiskGuard::start_with_cadence(
        disk_targets,
        prober,
        disk_guard_cfg,
        check_interval,
        probe_timeout,
    )?;
    let expected_identity = resolved_profile.persisted_identity(genesis.chain_id);
    BlockLog::verify_identity_read_only(
        &blocks_dir,
        &expected_identity,
        blocks_retained_dir.as_deref(),
    )
    .with_context(|| {
        format!(
            "finalized block log identity verification failed at {}",
            blocks_dir.display()
        )
    })?;

    let blocks = BlockLog::open_with_config(
        &blocks_dir,
        BlockLogConfig::default()
            .with_retained_dir(blocks_retained_dir)
            .with_read_only(true)
            .with_expected_identity(expected_identity.clone())
            .with_page_cache(crate::page_cache::SealedPageCachePolicy::disabled()),
    )
    .with_context(|| format!("opening finalized block log at {}", blocks_dir.display()))?;
    ensure!(
        blocks.first_block_num() == Some(1)
            && blocks.last_block_num().is_some_and(|n| n >= stop_block),
        "finalized block log must cover #1 through #{stop_block}"
    );
    let raw = legacy_genesis_signed_block(&genesis).to_fc_bytes()?;
    ensure!(
        blocks.get_raw_block_by_num(1)?.as_deref() == Some(raw.as_slice()),
        "archive block #1 differs from the specified genesis"
    );

    let code_binding = resolved_profile
        .default_code_cache_binding()
        .context("failed deriving genesis replay compiled-code cache binding")?;
    let mut engine = engine::Engine::new_with_ship_registry(
        &spec,
        &genesis,
        engine,
        code_binding,
        std::sync::Arc::clone(resolved_profile.ship_registry().tables()),
        resolved_profile.native_action_registry(),
        resolved_profile.action_admission_registry(),
    )?;
    disk_guard.check()?;
    std::fs::create_dir(&ship_dir).with_context(|| {
        format!(
            "creating fresh SHiP output directory {}",
            ship_dir.display()
        )
    })?;
    let store = ShipDiskStore::open_with_options(
        &ship_dir,
        ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            stride: stop_block,
            sync_on_append: false,
            chain_id: Some(genesis.chain_id),
            streams,
            expected_identity: Some(expected_identity),
            page_cache: crate::page_cache::SealedPageCachePolicy::disabled(),
            ..Default::default()
        },
    )?;
    let mut ship = history::ReplayShipWriter::for_backfill(store, streams, trace_debug_mode);
    let mut parent = genesis.genesis_block_id;
    disk_guard
        .check()
        .map_err(|trip| mid_run_backfill_disk_error(trip, &ship_dir))?;
    ship.write_genesis(&engine, &raw, parent)?;
    let backfill_started = Instant::now();
    for height in 2..=stop_block {
        disk_guard
            .check()
            .map_err(|trip| mid_run_backfill_disk_error(trip, &ship_dir))?;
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
        after_block(&disk_guard);
        // Backfill always replays from genesis block #1, so the range starts at 1 even though
        // the timed loop starts at height 2.
        progress.record(
            ProgressKind::ShipBackfill,
            height,
            (1, stop_block),
            backfill_started.elapsed(),
            || {
                crate::repack::measure_storage_bytes(&ship_dir)
                    .ok()
                    .map(|written| ProgressBytes {
                        written,
                        ratio: None,
                    })
            },
        );
        if height.is_multiple_of(1000) {
            tracing::info!(height, stop_block, "backfilling SHiP");
        }
    }
    disk_guard
        .check()
        .map_err(|trip| mid_run_backfill_disk_error(trip, &ship_dir))?;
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

pub(crate) fn open_archive(
    storage: &NodeStorageConfig,
    expected_identity: &PersistedIdentity,
    genesis: &LegacySpringGenesisState,
) -> Result<Option<GenesisReplayArchive>> {
    storage
        .genesis_archive_source()?
        .map(|p| {
            GenesisReplayArchive::open_with_identity(
                p,
                storage.blocks_spring_retained_dir.as_deref(),
                genesis,
                expected_identity,
            )
        })
        .transpose()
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn backfill_fixture(
        root: &Path,
        stop_block: u32,
        streams: ShipStreamMask,
    ) -> Result<std::path::PathBuf> {
        use crate::genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis};
        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let spring = root.join("spring");
        std::fs::create_dir(&spring)?;
        archive::write_alcor_fixture_archive(&spring, &genesis, 100)?;
        let source = GenesisReplayArchive::open(&spring, None, &genesis)?;
        let native = root.join("blocks");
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
        let ship_dir = root.join("ship");
        backfill_ship(ShipBackfillOptions {
            spec,
            genesis,
            blocks_dir: native,
            blocks_retained_dir: None,
            ship_dir: ship_dir.clone(),
            stop_block,
            engine: antelope_chain::exec::ExecutionTier::Wasmi,
            streams,
            trace_debug_mode: false,
            disk_guard: DiskGuardConfig::disabled(),
        })?;
        Ok(ship_dir)
    }

    #[test]
    fn ship_backfill_reports_periodic_progress() -> Result<()> {
        use crate::genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis};
        use std::sync::{Arc, Mutex};

        let root = tempfile::tempdir()?;
        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let spring = root.path().join("spring");
        std::fs::create_dir(&spring)?;
        archive::write_alcor_fixture_archive(&spring, &genesis, 10)?;
        let source = GenesisReplayArchive::open(&spring, None, &genesis)?;
        let native = root.path().join("blocks");
        {
            let mut log =
                BlockLog::open_with_config(&native, BlockLogConfig::native_v2().with_stride(100))?;
            for height in source.range() {
                let raw = source.read_raw(height)?;
                let id = SignedBlock::from_fc_bytes_exact(&raw, "Alcor fixture")?.block_id()?;
                log.append_raw_with_sync(height, id, &raw, false)?;
            }
            log.sync_all()?;
        }
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let resolved_profile = ProfileRegistry::builtin_spring_only().resolve_spec(&spec)?;
        let ship_dir = root.path().join("ship");
        backfill_ship_with_profile_and_progress(
            ShipBackfillOptions {
                spec,
                genesis,
                blocks_dir: native,
                blocks_retained_dir: None,
                ship_dir,
                stop_block: 10,
                engine: antelope_chain::exec::ExecutionTier::Wasmi,
                streams: ShipStreamMask::ALL,
                trace_debug_mode: false,
                disk_guard: DiskGuardConfig::disabled(),
            },
            Arc::new(OsDiskSpaceProber),
            resolved_profile,
            ProgressReporter::with_sink(Duration::ZERO, move |line| {
                sink.lock().expect("lock").push(line.to_owned());
            }),
        )?;

        let lines = lines.lock().unwrap();
        assert!(lines.len() >= 2, "{lines:#?}");
        assert!(
            lines
                .iter()
                .all(|line| line.starts_with("ship backfill:") && line.contains("/10 blocks")),
            "{lines:#?}"
        );
        assert!(
            lines
                .iter()
                .all(|line| line.contains("blocks/s") && line.contains("ETA")),
            "{lines:#?}"
        );
        Ok(())
    }

    #[test]
    fn ship_backfill_respects_disabled_streams() -> Result<()> {
        use crate::ship_store::ShipDiskStore;
        for streams in [
            ShipStreamMask::from_flags(true, false, false, true),
            ShipStreamMask::from_flags(true, true, true, false),
        ] {
            let root = tempfile::tempdir()?;
            let dir = backfill_fixture(root.path(), 100, streams)?;
            let store = ShipDiskStore::open(dir)?;
            for n in [1, 85, 100] {
                let record = store.get_block(n)?.unwrap();
                assert!(record.raw_block.is_some());
                assert_eq!(record.traces.is_some(), streams.traces);
                assert_eq!(record.deltas.is_some(), streams.deltas);
                assert_eq!(
                    record.finality_data.is_some(),
                    streams.finality_data && n >= 85
                );
            }
        }
        Ok(())
    }

    fn alcor_full_state_at_85(
        spec: &antelope_primitives::ChainSpec,
        genesis: &LegacySpringGenesisState,
        expected: &crate::ship_store::ShipDiskStore,
    ) -> Result<Vec<u8>> {
        use antelope_state::{ChainState, ReversibleLimits, SnapshotInput};

        let mut engine = engine::Engine::new(
            spec,
            genesis,
            antelope_chain::exec::ExecutionTier::Wasmi,
            antelope_chain::CodeCacheBinding::spring_builtin(),
        )?;
        let mut parent = genesis.genesis_block_id;
        for height in 2..=100 {
            let raw = expected.get_block(height)?.unwrap().raw_block.unwrap();
            (parent, _, _) = verify(&mut engine, &raw, height, parent, false)?;
            if let Some((height, id, snapshot)) = engine.checkpoint(1)? {
                assert_eq!(height, 85);
                assert_eq!(Some(id), expected.get_block_id(height)?);
                let mut state = ChainState::new_in_memory(ReversibleLimits::default());
                state.load_from_v8_snapshot(SnapshotInput::Bytes(&snapshot))?;
                let mut full = Vec::new();
                antelope_chain::ShipTableRegistry::spring().write_full_state_deltas(
                    &state,
                    height,
                    &mut full,
                    &mut |_, _| {},
                )?;
                return Ok(full);
            }
        }
        anyhow::bail!("Alcor fixture did not reach the Savanna checkpoint")
    }

    #[test]
    fn ship_backfill_replaces_first_native_v2_segment() -> Result<()> {
        use crate::{
            genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis},
            ship_initial_state::SHIP_INITIAL_STATE_MANIFEST_FILENAME,
            ship_store::{ShipDiskStore, ShipDiskStoreOptions, ShipStorageFormat},
        };
        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let root = tempfile::tempdir()?;
        let first = backfill_fixture(root.path(), 90, ShipStreamMask::ALL)?;
        let all_root = tempfile::tempdir()?;
        let all = backfill_fixture(all_root.path(), 100, ShipStreamMask::ALL)?;
        let expected = ShipDiskStore::open(&all)?;
        let live = root.path().join("live");
        let options = ShipDiskStoreOptions {
            format: ShipStorageFormat::NativeV2,
            stride: 10,
            chain_id: Some(genesis.chain_id),
            streams: ShipStreamMask::ALL,
            ..Default::default()
        };
        let manifest = live.join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
        let sidecar;
        {
            let mut ship = ShipDiskStore::open_with_options(&live, options.clone())?;
            let checkpoint = expected.get_block(85)?.unwrap();
            let full = alcor_full_state_at_85(&spec, &genesis, &expected)?;
            let state = ship.write_initial_state(
                85,
                checkpoint.block_id,
                checkpoint.prev_block_id.unwrap(),
                &mut |out| out.write_all(&full),
            )?;
            sidecar = state.sidecar_path.unwrap();
            assert!(manifest.is_file() && sidecar.is_file());
            assert_eq!(ship.get_block(85)?.unwrap().deltas, Some(full));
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
            assert_eq!(ship.trace_block_range(), (86, 101));
            assert_eq!(ship.delta_block_range(), (85, 101));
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
        let ship = ShipDiskStore::open_with_options(&live, options.clone())?;
        assert!(ship.initial_state().is_none());
        assert!(manifest.is_file() && sidecar.is_file());
        assert_eq!(ship.trace_block_range(), (1, 101));
        assert_eq!(ship.delta_block_range(), (1, 101));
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
        drop(ship);

        // The window starts inside the swapped segment, before the old checkpoint.
        let ship = ShipDiskStore::open_with_options(
            &live,
            ShipDiskStoreOptions {
                retain_blocks: Some(60),
                ..options
            },
        )?;
        assert_eq!(ship.first_block_num(), Some(1));
        assert_eq!(ship.begin_block(), 41);
        assert_eq!(ship.delta_block_range(), (41, 101));
        assert!(ship.initial_state().is_none());
        assert!(manifest.is_file() && sidecar.is_file());
        assert_eq!(ship.get_block(85)?, expected.get_block(85)?);
        Ok(())
    }

    #[test]
    fn ship_backfill_disk_guard_preflight_and_mid_run_abort() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Instant;

        use crate::disk_guard::DiskSpaceSnapshot;
        use crate::genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis};

        const GIB: u64 = 1024 * 1024 * 1024;

        struct FlipProber {
            calls: AtomicUsize,
            trip_after: usize,
        }
        impl DiskSpaceProber for FlipProber {
            fn probe(&self, _path: &Path) -> Result<DiskSpaceSnapshot> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                let avail = if n >= self.trip_after { GIB } else { 50 * GIB };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(77),
                })
            }
        }

        let spec = antelope_primitives::ChainSpec::from_toml_str(include_str!(
            "../../../../../specs/alcor-testnet.toml"
        ))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let root = tempfile::tempdir()?;
        let spring = root.path().join("spring");
        std::fs::create_dir(&spring)?;
        archive::write_alcor_fixture_archive(&spring, &genesis, 10)?;
        let source = GenesisReplayArchive::open(&spring, None, &genesis)?;
        let blocks_dir = root.path().join("blocks");
        {
            let mut log = BlockLog::open_with_config(
                &blocks_dir,
                BlockLogConfig::native_v2().with_stride(100),
            )?;
            for height in source.range() {
                let raw = source.read_raw(height)?;
                let id = SignedBlock::from_fc_bytes_exact(&raw, "Alcor fixture")?.block_id()?;
                log.append_raw_with_sync(height, id, &raw, false)?;
            }
            log.sync_all()?;
        }

        // 1. Pre-flight trip fails fast BEFORE creating `ship_dir`.
        let preflight_ship_dir = root.path().join("ship-preflight-full");
        let full_prober = Arc::new(FlipProber {
            calls: AtomicUsize::new(0),
            trip_after: 0,
        });
        let err = backfill_ship_with_prober(
            ShipBackfillOptions {
                spec: spec.clone(),
                genesis: genesis.clone(),
                blocks_dir: blocks_dir.clone(),
                blocks_retained_dir: None,
                ship_dir: preflight_ship_dir.clone(),
                stop_block: 10,
                engine: antelope_chain::exec::ExecutionTier::Wasmi,
                streams: ShipStreamMask::ALL,
                trace_debug_mode: false,
                disk_guard: DiskGuardConfig::default(),
            },
            full_prober,
        )
        .expect_err("99% full mount must fail ship backfill pre-flight");
        assert!(
            err.to_string()
                .contains("disk free-space threshold exceeded"),
            "unexpected error: {err:#}"
        );
        assert!(
            !err.to_string().contains("incomplete"),
            "pre-flight error must not falsely claim output was created: {err:#}"
        );
        assert!(
            !preflight_ship_dir.exists(),
            "ship_dir must not be created when pre-flight trips"
        );

        // 2. Mid-run trip: pre-flight passes, block #2 executes, then we arm the disk-full flip so
        //    the next background tick trips the guard and block #3 hits `disk_guard.check()?`.
        use std::sync::atomic::AtomicBool;
        struct ArmedProber {
            armed: Arc<AtomicBool>,
        }
        impl DiskSpaceProber for ArmedProber {
            fn probe(&self, _path: &Path) -> Result<DiskSpaceSnapshot> {
                let avail = if self.armed.load(Ordering::SeqCst) {
                    GIB
                } else {
                    50 * GIB
                };
                Ok(DiskSpaceSnapshot {
                    total_bytes: 100 * GIB,
                    available_bytes: avail,
                    reserved_bytes: 0,
                    fs_id: Some(77),
                })
            }
        }
        let mid_ship_dir = root.path().join("ship-mid-full");
        let armed = Arc::new(AtomicBool::new(false));
        let armed_hook = Arc::clone(&armed);
        let mid_err = backfill_ship_inner(
            ShipBackfillOptions {
                spec,
                genesis,
                blocks_dir,
                blocks_retained_dir: None,
                ship_dir: mid_ship_dir.clone(),
                stop_block: 10,
                engine: antelope_chain::exec::ExecutionTier::Wasmi,
                streams: ShipStreamMask::ALL,
                trace_debug_mode: false,
                disk_guard: DiskGuardConfig::default(),
            },
            Arc::new(ArmedProber { armed }),
            Duration::from_millis(15),
            Duration::from_millis(200),
            move |guard| {
                armed_hook.store(true, Ordering::SeqCst);
                let deadline = Instant::now() + Duration::from_secs(3);
                while guard.check().is_ok() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            },
        )
        .expect_err("mid-run disk-full tick must abort ship backfill");
        let mid_msg = mid_err.to_string();
        assert!(
            mid_msg.contains("disk free-space threshold exceeded"),
            "unexpected mid-run error: {mid_err:#}"
        );
        assert!(
            mid_msg.contains("incomplete and unsealed")
                && mid_msg.contains("delete it before retrying")
                && mid_msg.contains("do not point a node at it"),
            "mid-run backfill error must warn operator to delete incomplete output: {mid_msg}"
        );
        assert!(
            mid_ship_dir.exists(),
            "ship_dir was created because pre-flight passed"
        );
        assert!(
            !mid_ship_dir
                .join("retained")
                .join("ship-1-10.zseg")
                .exists(),
            "aborted mid-run backfill must not produce sealed final segment"
        );
        Ok(())
    }
}

use super::legacy_follower::LegacyFollower;
use super::prr047_p2p_tests::connect_peer;
use super::prr050_prr051_p2p_tests::{
    FAKE_IO, accept_fake_peer, expect_sync_request, read_msg, send_block, write_payload,
};
use super::prr052_prr078_runtime_tests::test_config;
use super::*;
use crate::genesis::{
    ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis,
    seed_legacy_genesis_chain_state,
};
use antelope_chain::{exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState};
use antelope_primitives::{FcReader, QuorumCertificateExtension, WireSignature};
use antelope_wasm_frontend::WasmConfig;
use std::str::FromStr;
use tokio::net::TcpListener;

fn append_fixture(blocks: &mut Vec<SignedBlock>, bytes: &[u8]) -> Result<()> {
    let mut reader = FcReader::new(bytes);
    while reader.remaining() != 0 {
        let block = SignedBlock::fc_decode(&mut reader)?;
        assert_eq!(block.block_num() as usize, blocks.len() + 1);
        blocks.push(block);
    }
    Ok(())
}

fn snapshot_at_15(spec: &ChainSpec, path: &Path) -> Result<Vec<SignedBlock>> {
    let genesis = resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, spec, None)?;
    let mut source = ChainState::new_in_memory(ReversibleLimits::default());
    seed_legacy_genesis_chain_state(&mut source, spec, &genesis)?;
    let mut replay = LegacyReplayState::from_genesis(
        spec.clone(),
        genesis.header.timestamp,
        genesis.spring_genesis.initial_key,
    )?;
    let mut executor =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)?;
    let mut blocks = Vec::new();
    append_fixture(
        &mut blocks,
        include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        ),
    )?;
    // Advance one past the snapshot so #15 is finalized, then discard reversible #16.
    for block in &blocks[1..=15] {
        replay = replay.apply_block(&mut source, &mut executor, block)?;
    }
    assert_eq!(replay.last_irreversible_block_num(), 15);
    source.commit_irreversible_with_sync(15, true)?;
    source.pop_reversible_block()?;
    source.export_to_v8_snapshot_writer(&mut fs::File::create(path)?)?;
    Ok(blocks)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_snapshot_cannot_displace_uncheckpointed_savanna_state() -> Result<()> {
    use antelope_state::{META_CHECKPOINT_KEY, StorageSlot, StorageWriteOp};

    let tmp = tempfile::tempdir()?;
    let mut cfg = test_config(tmp.path().to_owned(), ReplayBackendKind::Redb);
    let path = persistent_state_path(&cfg).unwrap();
    let open =
        || ChainState::open_redb(&path, DurabilityMode::Durable, ReversibleLimits::default());
    let mut state = open()?;
    state.load_from_v8_snapshot(Path::new(cfg.snapshot.as_ref().unwrap()))?;
    let original = state.get_block_state_raw()?.unwrap();
    state.backend().apply_batch(
        &[StorageWriteOp::Delete {
            slot: StorageSlot::SnapshotMeta,
            key: META_CHECKPOINT_KEY.to_vec(),
        }],
        Some(DurabilityMode::Durable),
    )?;
    drop(state);

    let legacy = tmp.path().join("legacy.bin");
    let spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    snapshot_at_15(&spec, &legacy)?;
    cfg.snapshot = Some(legacy.display().to_string());
    for reset in [false, true] {
        cfg.reset_from_snapshot = reset;
        let error = NodeRuntime::start(cfg.clone())
            .await
            .err()
            .context("accepted downgrade")?;
        assert!(
            format!("{error:#}").contains("refusing to replace Savanna state"),
            "{error:#}"
        );
        assert!(!crate::snapshot_import_marker::snapshot_import_marker_path(&path).exists());
        let state = open()?;
        assert!(!state.has_incomplete_snapshot_load()?);
        assert_eq!(state.get_block_state_raw()?.unwrap(), original);
        assert!(state.get_finalized_checkpoint()?.is_none());
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_resume_does_not_fill_a_log_gap_from_unauthenticated_fork_bytes() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let snapshot = tmp.path().join("legacy.bin");
    let mut cfg = test_config(tmp.path().to_owned(), ReplayBackendKind::Redb);
    cfg.spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    cfg.chain_id = cfg.spec.network.chain_id;
    cfg.snapshot = None;
    let blocks = snapshot_at_15(&cfg.spec, &snapshot)?;
    let mut state = ChainState::open_redb(
        persistent_state_path(&cfg).unwrap(),
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )?;
    state.load_from_v8_snapshot(&snapshot)?;
    drop(state);

    let dir = cfg.data_dir.join("blocks");
    let mut log = BlockLog::open(&dir)?;
    let previous_id = blocks[13].block_id()?;
    log.append_raw(14, previous_id, &blocks[13].to_fc_bytes()?)?;
    drop(log);
    let mut forks = ForkDbStore::open(cfg.data_dir.join("fork_db.dat"))?;
    let mut forged = blocks[14].clone();
    forged.signed_header.producer_signature = blocks[13].signed_header.producer_signature.clone();
    forks.insert(ForkDbEntry {
        block_num: 15,
        block_id: blocks[14].block_id()?,
        previous_id,
        raw_signed_block: forged.to_fc_bytes()?,
    })?;
    forks.persist()?;
    let error = NodeRuntime::start(cfg)
        .await
        .err()
        .context("accepted forged gap repair")?;
    assert!(
        format!("{error:#}").contains("behind legacy checkpoint #15"),
        "{error:#}"
    );
    let log = BlockLog::open(&dir)?;
    assert_eq!(log.last_block_num(), Some(14));
    assert!(log.get_raw_block_by_num(15)?.is_none());
    Ok(())
}

async fn sync_from_peer(
    node: &NodeRuntimeHandle,
    listener: &TcpListener,
    chain_id: Checksum256,
    blocks: &[SignedBlock],
    start: u32,
    end: u32,
    expected_lib: u32,
) -> Result<()> {
    let (mut peer, handshake) = accept_fake_peer(listener, chain_id, end - start + 1).await;
    assert_eq!(handshake.fork_db_head_num, start - 1);
    assert_eq!(
        handshake.fork_db_head_id,
        blocks[start as usize - 2].block_id()?
    );
    assert_eq!(expect_sync_request(&mut peer).await, (start, end));
    // Deliver a child before its missing parent. The peer must remain connected
    // and replay the buffered child; there is no second copy on this connection.
    let requested = &blocks[start as usize - 1..end as usize];
    for block in requested[..2].iter().rev().chain(&requested[2..]) {
        send_block(&mut peer, &block.to_fc_bytes()?).await?;
    }
    let head = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let head = node.head_state().await?;
            if head.block_num >= end {
                return Ok::<_, anyhow::Error>(head);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(head.block_num, end);
    assert_eq!(head.block_id, blocks[end as usize - 1].block_id()?);
    assert_eq!(head.last_irreversible_block_num, expected_lib);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn peer_batch_crosses_legacy_handoff_with_out_of_order_critical_child() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = transition_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let node = NodeRuntime::start(cfg.clone()).await?;
    for block in &blocks[15..82] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    node.shutdown();
    node.wait_stopped().await?;
    fs::remove_file(cfg.snapshot.take().unwrap())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.p2p_peers = vec![listener.local_addr()?.to_string()];
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    let chain_id = cfg.chain_id;
    let node = NodeRuntime::start(cfg).await?;
    // Send #84 before #83, then all the proper descendants on this socket.
    sync_from_peer(&node, &listener, chain_id, &blocks, 83, 90, 88).await?;
    let info: serde_json::Value = Client::new()
        .get(format!(
            "http://{}/v1/chain/get_info",
            node.http_local_addr().unwrap()
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(info["head_block_id"], blocks[89].block_id()?.to_string());
    assert_eq!(
        info["last_irreversible_block_id"],
        blocks[87].block_id()?.to_string()
    );
    for block in &blocks[81..90] {
        let raw = node
            .writer
            .provider
            .get_raw_block_by_num(block.block_num())
            .context("handoff left a block gap")?;
        assert_eq!(raw, block.to_fc_bytes()?);
    }
    node.shutdown();
    node.wait_stopped().await
}

fn transition_fixture(
    root: &Path,
    backend: ReplayBackendKind,
) -> Result<(NodeRuntimeConfig, Vec<SignedBlock>)> {
    let mut cfg = test_config(root.join("node"), backend);
    cfg.spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    cfg.chain_id = cfg.spec.network.chain_id;
    let snapshot = root.join("legacy.bin");
    cfg.snapshot = Some(snapshot.display().to_string());
    let mut blocks = snapshot_at_15(&cfg.spec, &snapshot)?;
    append_fixture(
        &mut blocks,
        include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
        ),
    )?;
    append_fixture(
        &mut blocks,
        include_bytes!("../../tests/fixtures/alcor_genesis_blocks_87_to_100.fc"),
    )?;
    Ok((cfg, blocks))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_snapshot_replay_p2p_and_rpc_agree_across_reordered_batches() -> Result<()> {
    use crate::replay::{ReplayConfig, ReplaySource, run_replay};

    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = transition_fixture(tmp.path(), ReplayBackendKind::Mem)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut replay = ReplayConfig {
        chain_id: cfg.chain_id,
        spec: cfg.spec.clone(),
        allow_chain_id_override: false,
        snapshot: cfg.snapshot.clone().unwrap(),
        snapshot_sha256: None,
        allow_insecure_http: true,
        backend: ReplayBackendKind::Mem,
        redb_path: None,
        mdbx_path: None,
        temp_dir: Some(tmp.path().join("scratch")),
        snapshot_sort_memory_mb: None,
        engine: ExecutionTier::Wasmi,
        source: Some(ReplaySource::P2pPeer(listener.local_addr()?.to_string())),
        max_blocks: None,
        end_block: Some(19),
        export_snapshot: Some(tmp.path().join("p2p.bin")),
        compare_snapshot: None,
        strict_code_meta: false,
        deltas_out: None,
        tx_access_log: None,
        verify_ship_deltas: None,
        json_report: None,
        timeout: Duration::from_secs(10),
        max_frame_bytes: 1024 * 1024,
        sync_batch_size: 2,
        max_rpc_response_bytes: None,
        contracts_console: false,
        disk_guard: crate::disk_guard::DiskGuardConfig::disabled(),
    };
    let serve = async {
        let (mut peer, handshake) = accept_fake_peer(&listener, cfg.chain_id, 4).await;
        // DPoS votes at the snapshot lag the database root. Advertise the trusted
        // root, not the earlier vote or a zero hash.
        assert_eq!(handshake.fork_db_root_num, 15);
        assert_eq!(handshake.fork_db_root_id, blocks[14].block_id()?);
        for start in [16, 18] {
            assert_eq!(expect_sync_request(&mut peer).await, (start, start + 1));
            for height in [start + 1, start] {
                send_block(&mut peer, &blocks[height as usize - 1].to_fc_bytes()?).await?;
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let (p2p, ()) = tokio::try_join!(run_replay(replay.clone()), serve)?;
    assert_eq!(p2p.head_block_id, blocks[18].block_id()?.to_string());
    assert_eq!(p2p.blocks_replayed, 4);

    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    let node = NodeRuntime::start(cfg).await?;
    for block in &blocks[15..19] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    replay.source = Some(ReplaySource::Rpc(format!(
        "http://{}",
        node.http_local_addr().unwrap()
    )));
    replay.compare_snapshot = replay.export_snapshot.take();
    let rpc = run_replay(replay).await;
    node.shutdown();
    node.wait_stopped().await?;
    let rpc = rpc?;
    assert_eq!(rpc.head_block_id, p2p.head_block_id);
    assert_eq!(rpc.lib_final, p2p.lib_final);
    Ok(())
}

async fn reject_successor(node: &NodeRuntimeHandle, block: &SignedBlock) -> Result<()> {
    let head = node.head_state().await?;
    assert_eq!(block.signed_header.header.previous, head.block_id);
    let provider = &node.writer.provider;
    let advertised = provider.head_info();
    let committed = node.committed_lib_block_num();
    let log_tip = node.block_log_last_block_num();
    let savanna_id = || node.writer.savanna_head().map(|h| h.block_id());
    let published = savanna_id();
    let ship = node.ship_archive().unwrap();
    ship.flush_async().await;
    let status = ship.status_v1();

    let err = node
        .apply_raw_block(block.to_fc_bytes()?)
        .await
        .unwrap_err();
    assert!(!err.is::<UnlinkableBlockError>(), "{err:#}");
    assert_eq!(node.head_state().await?, head);
    assert_eq!(savanna_id(), published);
    assert_eq!(provider.head_info(), advertised);
    assert_eq!(node.committed_lib_block_num(), committed);
    assert_eq!(node.block_log_last_block_num(), log_tip);
    assert!(!provider.block_gate.is_known(&block.block_id()?));
    assert!(provider.get_raw_block_by_num(block.block_num()).is_none());
    ship.flush_async().await;
    assert_eq!(ship.status_v1(), status);
    assert!(ship.get_block(block.block_num()).is_none());
    Ok(())
}

async fn reopen_follower(
    node: NodeRuntimeHandle,
    cfg: &NodeRuntimeConfig,
    checkpoint: u32,
) -> Result<NodeRuntimeHandle> {
    let head = node.head_state().await?;
    let advertised = node.writer.provider.head_info();
    node.shutdown();
    node.wait_stopped().await?;
    let node =
        NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default()).await?;
    assert!(
        matches!(
            node.boot_mode(),
            BootMode::Resumed { checkpoint_block_num, .. } if *checkpoint_block_num == checkpoint
        ),
        "{:?}",
        node.boot_mode()
    );
    assert_eq!(node.head_state().await?, head);
    assert_eq!(node.writer.provider.head_info(), advertised);
    assert_eq!(node.committed_lib_block_num(), checkpoint);
    Ok(node)
}

async fn check_proper_history(
    node: &NodeRuntimeHandle,
    blocks: &[SignedBlock],
    traces_and_deltas: bool,
    finality: bool,
) -> Result<()> {
    let head = node.head_state().await?;
    let ship = node.ship_archive().context("missing live SHiP archive")?;
    ship.flush_async().await;
    let status = ship.status_v1();
    assert_eq!(status.base.head.block_id, head.block_id);
    assert_eq!(
        status.base.last_irreversible.block_num,
        head.last_irreversible_block_num
    );
    assert_eq!(
        (
            status.finality_data_begin_block,
            status.finality_data_end_block
        ),
        if finality {
            (85, head.block_num + 1)
        } else {
            (0, 0)
        }
    );
    assert!(ship.get_block(83).is_none());
    // A chain-state baseline at the critical head is not a proper block.
    assert!(
        ship.get_block(84)
            .is_none_or(|record| record.finality_data.is_none())
    );
    for block in &blocks[84..head.block_num as usize] {
        let record = ship
            .get_block(block.block_num())
            .with_context(|| format!("missing SHiP block #{}", block.block_num()))?;
        assert_eq!(record.block_id, block.block_id()?);
        assert_eq!(record.traces.is_some(), traces_and_deltas);
        assert_eq!(record.deltas.is_some(), traces_and_deltas);
        assert_eq!(record.finality_data.is_some(), finality);
        if let Some(bytes) = record.finality_data {
            // Spring finality_data_t: v1.0, active policy, action and reversible roots, QC.
            let mut r = FcReader::new(&bytes);
            assert_eq!((u32::fc_decode(&mut r)?, u32::fc_decode(&mut r)?), (1, 0));
            assert_eq!(u32::fc_decode(&mut r)?, 1);
            let _action_root = Checksum256::fc_decode(&mut r)?;
            let _reversible_root = Checksum256::fc_decode(&mut r)?;
            let ext = block
                .signed_header
                .header
                .extract_finality_extension()?
                .unwrap();
            assert_eq!(u32::fc_decode(&mut r)?, ext.qc_claim.block_num);
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_transition_restart_reconstructs_the_uninterrupted_finality_state() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = transition_fixture(tmp.path(), ReplayBackendKind::Redb)?;
    let mut reference = cfg.clone();
    reference.data_dir = tmp.path().join("uninterrupted");
    reference.backend = ReplayBackendKind::Mem;
    let uninterrupted = NodeRuntime::start(reference).await?;
    let mut node = NodeRuntime::start(cfg.clone()).await?;
    fs::remove_file(cfg.snapshot.take().unwrap())?;
    for block in &blocks[15..87] {
        let raw = block.to_fc_bytes()?;
        uninterrupted.apply_raw_block(raw.clone()).await?;
        node.apply_raw_block(raw).await?;
        let height = block.block_num();
        if height < 83 {
            continue;
        }
        let head = uninterrupted.head_state().await?;
        assert_eq!(node.head_state().await?, head);
        if height == 83 {
            // A second, unsigned schedule cannot displace the selected IF genesis.
            let mut rival = block.clone();
            let ext = rival
                .signed_header
                .header
                .header_extensions
                .iter_mut()
                .find(|e| e.kind == antelope_primitives::FinalityExtension::EXTENSION_ID)
                .unwrap();
            let mut policy = antelope_primitives::FinalityExtension::from_fc_bytes(&ext.data)?;
            policy.new_finalizer_policy_diff.as_mut().unwrap().threshold += 1;
            ext.data = policy.to_fc_bytes()?;
            assert_ne!(block.block_id()?, rival.block_id()?);
            assert!(node.apply_raw_block(rival.to_fc_bytes()?).await.is_err());
            assert_eq!(node.head_state().await?, head);
            assert!(node.writer.savanna_head().is_none());
            // Enable periodic exports on the next reopen, inside the handoff.
            cfg.snapshot_interval_blocks = Some(1);
            cfg.snapshot_dir = Some(tmp.path().join("periodic"));
        }
        let output = tmp.path().join("manual.bin");
        let automatic = tmp.path().join("periodic").join(format!(
            "snapshot-h{height}-{}.bin",
            &head.block_id.to_string()[..12]
        ));
        if height < 87 {
            // Observe the acknowledged disk image *before* graceful shutdown
            // can persist any buffered entries or flush a deferred checkpoint.
            assert_eq!(node.committed_lib_block_num(), 82);
            let forks = ForkDbStore::open(cfg.data_dir.join("fork_db.dat"))?;
            for signed in &blocks[82..height as usize] {
                let entry = forks
                    .get_by_id(&signed.block_id()?)
                    .context("lost acknowledged bridge block")?;
                assert_eq!(entry.raw_signed_block, signed.to_fc_bytes()?);
            }
            let error = node
                .export_snapshot_now(Some(output.clone()))
                .await
                .unwrap_err();
            assert!(format!("{error:#}").contains("restorable consensus checkpoint"));
            assert!(!output.exists() && !automatic.exists());
            assert_eq!(node.committed_lib_block_num(), 82);
        } else {
            assert!(automatic.is_file());
            let exported = node.export_snapshot_now(Some(output)).await?;
            assert_eq!(exported.block_id, head.block_id);
            let mut copy = ChainState::new_in_memory(ReversibleLimits::default());
            copy.load_from_v8_snapshot(SnapshotInput::Path(&exported.path))?;
            assert_eq!(
                copy.get_finalized_checkpoint()?.unwrap().block_id,
                head.block_id.0
            );
        }
        node = reopen_follower(node, &cfg, if height == 87 { 85 } else { 82 }).await?;
        assert_eq!(node.head_state().await?, head);
        // Includes the whole finality core, active/pending/proposed policies,
        // last QC, vote digests and feature activations, not just a matching ID.
        assert_eq!(
            node.writer.savanna_head(),
            uninterrupted.writer.savanna_head(),
            "after #{height}"
        );
    }
    uninterrupted.shutdown();
    node.shutdown();
    uninterrupted.wait_stopped().await?;
    node.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_snapshot_crosses_savanna_and_restarts_on_both_sides_of_first_proper_lib()
-> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = transition_fixture(tmp.path(), ReplayBackendKind::Redb)?;
    cfg.ship_dir = Some(tmp.path().join("history"));
    cfg.finality_data_history = true;
    let mut node =
        NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default()).await?;
    fs::remove_file(cfg.snapshot.take().unwrap())?;
    // #34 starts the second fixture, not IF genesis. Locate the consensus boundaries.
    let if_genesis = blocks
        .iter()
        .find(|b| !b.signed_header.header.is_legacy_block())
        .unwrap();
    let proper = blocks.iter().find(|b| b.is_proper_svnn_block()).unwrap();
    let strong = blocks
        .iter()
        .find(|b| {
            b.is_proper_svnn_block()
                && extract_qc_from_signed_block(b).is_some_and(|qc| qc.is_strong())
        })
        .unwrap();
    assert_eq!(
        (
            if_genesis.block_num(),
            proper.block_num(),
            strong.block_num()
        ),
        (83, 85, 86)
    );

    for block in &blocks[15..] {
        let height = block.block_num();
        if matches!(height, 83 | 84) {
            // Invalid DPoS signatures on IF genesis and the critical block leave the
            // real block's ID unchanged. Subsequent admission must still execute it.
            let mut forged = block.clone();
            forged.signed_header.producer_signature = blocks[height as usize - 2]
                .signed_header
                .producer_signature
                .clone();
            reject_successor(&node, &forged).await?;
        }
        match height {
            84 => {
                let mut early = proper.clone();
                early.signed_header.header.previous = if_genesis.block_id()?;
                reject_successor(&node, &early).await?;
            }
            85 => {
                let mut malformed = block.clone();
                malformed.signed_header.header.header_extensions.clear();
                reject_successor(&node, &malformed).await?;
            }
            86 => {
                // Replace only the unsigned QC signature with a valid signature for
                // a different target. The genuine #86 must remain admissible.
                let mut forged = block.clone();
                let mut qc = extract_qc_from_signed_block(block).unwrap();
                qc.active_policy_sig.sig = extract_qc_from_signed_block(&blocks[86])
                    .unwrap()
                    .active_policy_sig
                    .sig;
                let ext = forged
                    .block_extensions
                    .iter_mut()
                    .find(|e| e.kind == QuorumCertificateExtension::EXTENSION_ID)
                    .unwrap();
                ext.data = QuorumCertificateExtension { qc }.to_fc_bytes()?;
                assert_eq!(forged.block_id()?, block.block_id()?);
                reject_successor(&node, &forged).await?;
            }
            _ => {}
        }
        let result = node
            .apply_raw_block(block.to_fc_bytes()?)
            .await
            .with_context(|| format!("following Alcor #{height}"))?;
        assert_eq!(result.block_id, block.block_id()?);
        match height {
            33 | 82 => node = reopen_follower(node, &cfg, height - 1).await?,
            83 => {
                assert!(node.writer.savanna_head().is_none());
                let ship = node.ship_archive().unwrap();
                ship.flush_async().await;
                let status = ship.status_v1();
                assert_eq!(
                    (
                        status.base.trace_end_block,
                        status.base.chain_state_end_block,
                        status.finality_data_end_block
                    ),
                    (0, 0, 0)
                );
            }
            84 => {
                let head = node.head_state().await?;
                let published = node
                    .writer
                    .savanna_head()
                    .context("missing critical head")?;
                assert_eq!(published.block_id(), head.block_id);
                assert_eq!(published.active_finalizer_policy().generation, 1);
                assert_eq!(head.last_irreversible_block_num, 83);
            }
            86 => {
                // Genesis replay oracle: the first strong QC certifies #85 but does
                // not finalize it. The last restartable legacy checkpoint is #82.
                assert_eq!(
                    result.block_id.to_string(),
                    "000000567be185fa3659a7eb779d17b92158a1bc71b7e40b14c227033e0a625c"
                );
                assert_eq!(result.last_irreversible_block_num, 83);
                check_proper_history(&node, &blocks, true, true).await?;
                node = reopen_follower(node, &cfg, 82).await?;
                let head = node.writer.savanna_head().unwrap();
                assert_eq!(head.block_id(), result.block_id);
                assert_eq!(head.latest_qc_claim().block_num, 85);
                assert!(head.latest_qc_claim().is_strong);
                check_proper_history(&node, &blocks, true, true).await?;
            }
            87 => {
                assert_eq!(result.last_irreversible_block_num, 85);
                node = reopen_follower(node, &cfg, 85).await?;
                assert_eq!(
                    node.writer.provider.head_info().lib_block_id,
                    proper.block_id()?
                );
            }
            _ => {}
        }
    }
    // Same tip and irreversible prefix as genesis_replay::engine's Spring fixture.
    let head = node.head_state().await?;
    assert_eq!(
        (head.block_num, head.last_irreversible_block_num),
        (100, 98)
    );
    assert_eq!(
        head.block_id.to_string(),
        "0000006411e07aa7636610826cf7e1e5cf0e4d03caa1155fabcb2825de7e91e5"
    );
    assert_eq!(
        node.writer.provider.head_info().lib_block_id,
        blocks[97].block_id()?
    );
    check_proper_history(&node, &blocks, true, true).await?;
    node.shutdown();
    node.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_snapshot_ship_respects_finality_only_and_disabled_finality() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (cfg, blocks) = transition_fixture(tmp.path(), ReplayBackendKind::Mem)?;
    for finality_only in [true, false] {
        let mut cfg = cfg.clone();
        cfg.finality_data_history = finality_only;
        if finality_only {
            cfg.ship_dir = Some(tmp.path().join("history"));
        } else {
            cfg.data_dir = tmp.path().join("listener");
            cfg.ship_listen = Some("127.0.0.1:0".parse()?);
        }
        let storage = NodeStorageConfig {
            ship_format: ShipStorageFormat::Spring,
            ship_trace_history: !finality_only,
            ship_chain_state_history: !finality_only,
            ..Default::default()
        };
        let node = NodeRuntime::start_with_storage_options(cfg, storage).await?;
        assert_eq!(node.ship_local_addr().is_some(), !finality_only);
        for block in &blocks[15..86] {
            node.apply_raw_block(block.to_fc_bytes()?).await?;
        }
        check_proper_history(&node, &blocks, !finality_only, finality_only).await?;
        node.shutdown();
        node.wait_stopped().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn borrowed_reads_race_the_live_legacy_writer_across_lib() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let snapshot = tmp.path().join("legacy.bin");
    let spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    let blocks = snapshot_at_15(&spec, &snapshot)?;
    let mut cfg = test_config(tmp.path().join("node"), ReplayBackendKind::Redb);
    cfg.chain_id = spec.network.chain_id;
    cfg.spec = spec;
    cfg.snapshot = Some(snapshot.display().to_string());
    let node = NodeRuntime::start(cfg).await?;
    let provider = Arc::clone(&node.writer.provider);
    provider.cache.write().unwrap().byte_limit = 1;
    let expected = blocks[15].to_fc_bytes()?;
    node.apply_raw_block(expected.clone()).await?;
    let id = blocks[15].block_id()?;
    assert_eq!(
        provider.cache.read().unwrap().borrowed_bytes,
        expected.len()
    );
    // One start signal only. No ordering between subsequent lookups and the
    // real writer's append, state commit, fork pruning and cache publication.
    let (ready, started) = tokio::sync::oneshot::channel();
    let (finish, mut done) = tokio::sync::oneshot::channel();
    let reader = tokio::task::spawn_blocking(move || {
        let check = || {
            assert_eq!(provider.get_raw_block_by_num(16).as_ref(), Some(&expected));
            assert_eq!(provider.get_raw_block_by_id(&id).as_ref(), Some(&expected));
        };
        check();
        ready.send(()).unwrap();
        while matches!(
            done.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty)
        ) {
            check();
            std::thread::yield_now();
        }
        check();
        assert!(provider.head_info().lib_block_num >= 16);
        assert!(provider.cache.read().unwrap().raw_by_num(16).is_none());
    });
    started.await?;
    for block in &blocks[16..20] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    let _ = finish.send(());
    reader.await?;
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_snapshot_sync_rejects_invalid_successors_and_resumes_reversible_head() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let snapshot = tmp.path().join("legacy.bin");
    let spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    let blocks = snapshot_at_15(&spec, &snapshot)?;
    let mut cfg = test_config(tmp.path().join("node"), ReplayBackendKind::Redb);
    cfg.chain_id = spec.network.chain_id;
    cfg.spec = spec;
    cfg.snapshot = Some(snapshot.display().to_string());
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    // Use the actual CLI default for the SHiP stream selector on boot and resume.
    let defaults = crate::config::resolve_run_options(
        None,
        crate::config::RunCliOverrides {
            spec: Some("specs/alcor-testnet.toml".into()),
            snapshot: cfg.snapshot.clone(),
            ..Default::default()
        },
    )?;
    cfg.finality_data_history = defaults.finality_data_history;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.p2p_peers = vec![listener.local_addr()?.to_string()];
    let node = NodeRuntime::start(cfg.clone()).await?;
    assert!(matches!(
        node.boot_mode(),
        BootMode::Snapshot { block_num: 15 }
    ));
    assert!(node.pause_production().await.is_err());
    sync_from_peer(&node, &listener, cfg.chain_id, &blocks, 16, 25, 24).await?;
    let before = node.head_state().await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = Client::new();
    let discovery = client
        .get(format!("{base}/get_light_stream_info"))
        .send()
        .await?;
    assert_eq!(discovery.status(), reqwest::StatusCode::NOT_FOUND);
    let upgrade = client
        .get(format!("{base}/light_stream?from=24"))
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .header("Sec-WebSocket-Version", "13")
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .send()
        .await?;
    assert_eq!(upgrade.status(), reqwest::StatusCode::NOT_FOUND);
    let info: serde_json::Value = client
        .get(format!("{base}/get_info"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(info["head_block_id"], before.block_id.to_string());
    assert_eq!(info["last_irreversible_block_num"], 24);
    for n in [24, 25] {
        let block: serde_json::Value = client
            .post(format!("{base}/get_block"))
            .json(&serde_json::json!({"block_num_or_id": n.to_string()}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(block["id"], blocks[n - 1].block_id()?.to_string());
    }
    let committed = node.committed_lib_block_num();
    assert_eq!(committed, 24);
    let log_tip = node.block_log_last_block_num();
    assert_eq!(log_tip, 24);
    let exported = node
        .export_snapshot_now(Some(tmp.path().join("tip.bin")))
        .await?;
    assert_eq!(exported.block_id, before.block_id);
    let mut copy = ChainState::new_in_memory(ReversibleLimits::default());
    copy.load_from_v8_snapshot(SnapshotInput::Path(&exported.path))?;
    assert_eq!(
        LegacyReplayState::from_chain_state(cfg.spec.clone(), &mut copy)?.block_id(),
        before.block_id
    );

    // The signature isn't part of the block ID. Rejecting this copy must not poison
    // deduplication or persist it in place of the real #26 on the next sync.
    let mut forged = blocks[25].clone();
    forged.signed_header.producer_signature = blocks[24].signed_header.producer_signature.clone();
    assert_eq!(forged.block_id()?, blocks[25].block_id()?);
    let mut unlinked = blocks[25].clone();
    unlinked.signed_header.header.previous.0[31] ^= 1;
    for (invalid, missing_parent) in [(forged, false), (unlinked, true)] {
        let error = node
            .apply_raw_block(invalid.to_fc_bytes()?)
            .await
            .unwrap_err();
        assert_eq!(
            error.is::<UnlinkableBlockError>(),
            missing_parent,
            "{error:#}"
        );
        assert_eq!(node.head_state().await?, before);
        assert_eq!(node.committed_lib_block_num(), committed);
        assert_eq!(node.block_log_last_block_num(), log_tip);
    }
    node.shutdown();
    node.wait_stopped().await?;

    fs::remove_file(snapshot)?;
    cfg.snapshot = None;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.p2p_peers = vec![listener.local_addr()?.to_string()];
    let chain_id = cfg.chain_id;
    let node = NodeRuntime::start(cfg).await?;
    assert!(matches!(
        node.boot_mode(),
        BootMode::Resumed {
            checkpoint_block_num: 24,
            replayed_fork_db_blocks: 1,
            ..
        }
    ));
    assert_eq!(node.head_state().await?, before);
    assert_eq!(node.committed_lib_block_num(), 24);
    sync_from_peer(&node, &listener, chain_id, &blocks, 26, 33, 32).await?;
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

fn alcor_genesis_fixture(
    root: &Path,
    backend: ReplayBackendKind,
) -> Result<(NodeRuntimeConfig, Vec<SignedBlock>)> {
    let spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    let genesis = resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
    let genesis_json = root.join("genesis.json");
    fs::write(&genesis_json, ALCOR_TESTNET_LEGACY_GENESIS_JSON)?;
    let mut cfg = test_config(root.join("node"), backend);
    cfg.spec = spec;
    cfg.chain_id = genesis.chain_id;
    cfg.snapshot = None;
    cfg.genesis_json = Some(genesis_json);
    cfg.p2p_listen = Some("127.0.0.1:0".parse()?);
    let mut blocks = Vec::new();
    append_fixture(
        &mut blocks,
        include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        ),
    )?;
    append_fixture(
        &mut blocks,
        include_bytes!(
            "../../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
        ),
    )?;
    append_fixture(
        &mut blocks,
        include_bytes!("../../tests/fixtures/alcor_genesis_blocks_87_to_100.fc"),
    )?;
    Ok((cfg, blocks))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_persists_mdbx_blocks_and_ship_before_savanna() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let ship_dir = tmp.path().join("ship");
    cfg.ship_dir = Some(ship_dir.clone());
    cfg.ship_retain_blocks = 0;

    let node =
        NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default()).await?;
    assert_eq!(node.boot_mode(), &BootMode::Genesis { block_num: 1 });
    let initial = node.head_state().await?;
    assert_eq!(initial.block_num, 1);
    assert_eq!(initial.block_id, blocks[0].block_id()?);
    assert_eq!(node.committed_lib_block_num(), 1);
    assert_eq!(node.block_log_last_block_num(), 1);
    let ship = node.ship_archive().context("missing live SHiP archive")?;
    let ship_genesis = ship.get_block(1).context("missing genesis SHiP block #1")?;
    assert_eq!(ship_genesis.block_id, blocks[0].block_id()?);
    assert_eq!(ship_genesis.traces.as_deref(), Some([0].as_slice()));
    assert!(
        ship_genesis
            .deltas
            .as_ref()
            .is_some_and(|deltas| deltas.len() > 1)
    );

    // Apply just 5 legacy blocks (#2..=#6), well before Savanna activation (#83).
    for block in &blocks[1..6] {
        let applied = node.apply_raw_block(block.to_fc_bytes()?).await?;
        assert_eq!(applied.block_id, block.block_id()?);
    }
    let head = node.head_state().await?;
    assert_eq!(head.block_num, 6);
    assert_eq!(head.last_irreversible_block_num, 5);
    assert_eq!(node.committed_lib_block_num(), 5);
    assert_eq!(node.block_log_last_block_num(), 5);
    assert!(node.writer.savanna_head().is_none());

    for height in 1..=5u32 {
        let raw = node
            .writer
            .provider
            .get_raw_block_by_num(height)
            .with_context(|| format!("missing BlockLog block #{height}"))?;
        assert_eq!(raw, blocks[height as usize - 1].to_fc_bytes()?);
        let record = ship
            .get_block(height)
            .with_context(|| format!("missing SHiP block #{height}"))?;
        assert_eq!(record.block_id, blocks[height as usize - 1].block_id()?);
        assert!(record.traces.is_some(), "missing traces at #{height}");
        assert!(record.deltas.is_some(), "missing deltas at #{height}");
    }
    node.shutdown();
    node.wait_stopped().await?;

    // Verify durable MDBX, BlockLog, and ShipDiskStore contents directly on disk.
    let state = ChainState::open_mdbx(
        persistent_state_path(&cfg).unwrap(),
        DurabilityMode::Durable,
        ReversibleLimits::default(),
    )?;
    let ckpt = state
        .get_finalized_checkpoint()?
        .context("missing persisted MDBX legacy checkpoint")?;
    assert_eq!(ckpt.block_num, 5);
    assert_eq!(ckpt.block_id, blocks[4].block_id()?.0);
    drop(state);

    let log = BlockLog::open_with_config(
        cfg.data_dir.join("blocks"),
        BlockLogConfig::default().with_read_only(true),
    )?;
    assert_eq!(log.first_block_num(), Some(1));
    assert_eq!(log.last_block_num(), Some(5));
    // SHiP also holds the reversible head (#6), as Spring does; the block log only final blocks.
    let store = ShipDiskStore::open(&ship_dir)?;
    assert_eq!(store.first_block_num(), Some(1));
    assert_eq!(store.last_block_num(), Some(6));

    // Also confirm the fast path when SHiP is disabled writes MDBX + BlockLog with no SHiP.
    let no_ship_root = tempfile::tempdir()?;
    let (no_ship_cfg, _) = alcor_genesis_fixture(no_ship_root.path(), ReplayBackendKind::Mdbx)?;
    let fast_node =
        NodeRuntime::start_with_storage_options(no_ship_cfg, NodeStorageConfig::default()).await?;
    assert!(fast_node.ship_archive().is_none());
    for block in &blocks[1..6] {
        fast_node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert_eq!(fast_node.committed_lib_block_num(), 5);
    assert_eq!(fast_node.block_log_last_block_num(), 5);
    fast_node.shutdown();
    fast_node.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_restart_mid_sync_resumes_mdbx_blocks_and_ship() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let ship_dir = tmp.path().join("ship");
    cfg.ship_dir = Some(ship_dir.clone());
    cfg.ship_retain_blocks = 0;
    cfg.monitor_listen = Some("127.0.0.1:0".parse()?);

    // Boot from --genesis-json and sync mid-legacy (#2..=#15).
    let node =
        NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default()).await?;
    assert_eq!(node.boot_mode(), &BootMode::Genesis { block_num: 1 });
    for block in &blocks[1..15] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    let before = node.head_state().await?;
    assert_eq!(before.block_num, 15);
    assert_eq!(before.last_irreversible_block_num, 14);
    // SHiP serves the head, as Spring does, not only up to LIB.
    let ship = node.ship_archive().context("missing SHiP archive")?;
    let status = ship.status_v1().base;
    assert_eq!(
        (status.head.block_num, status.last_irreversible.block_num),
        (15, 14)
    );
    assert_eq!(
        ship.get_block(15).map(|record| record.block_id),
        Some(blocks[14].block_id()?)
    );
    node.shutdown();
    node.wait_stopped().await?;

    // Restart with the exact same --genesis-json config: must resume from MDBX checkpoint #14
    // + fork_db #15, NOT restart from block #1.
    let resumed =
        NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default()).await?;
    assert_eq!(
        resumed.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 14,
            replayed_fork_db_blocks: 1,
        }
    );
    assert_eq!(resumed.head_state().await?, before);
    assert_eq!(resumed.committed_lib_block_num(), 14);
    assert_eq!(resumed.block_log_last_block_num(), 14);
    for block in &blocks[15..25] {
        resumed.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert_eq!(resumed.head_state().await?.block_num, 25);
    assert_eq!(resumed.committed_lib_block_num(), 24);
    // Block #21 executes the eosio.boot activation contract on the legacy writer path, so
    // the block telemetry must carry the executor's real WASM cache stats (not defaults).
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr = resumed
            .monitor_local_addr()
            .context("monitor listener missing")?;
        let mut stream = tokio::net::TcpStream::connect(addr).await?;
        stream
            .write_all(
                b"GET /api/snapshot HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        let body = String::from_utf8(response)?;
        let (_, json) = body.split_once("\r\n\r\n").context("missing HTTP body")?;
        let snapshot: serde_json::Value = serde_json::from_str(json)?;
        let cache = snapshot
            .get("wasm_cache")
            .context("snapshot missing wasm_cache")?;
        let misses = cache["misses"].as_u64().unwrap_or(0);
        let cached_modules = cache["cached_modules"].as_u64().unwrap_or(0);
        assert!(
            misses > 0 || cached_modules > 0,
            "legacy telemetry reported empty wasm_cache after a contract block: {cache}"
        );
    }
    resumed.shutdown();
    resumed.wait_stopped().await?;

    // Restart again WITHOUT --genesis-json: resumes directly from persisted MDBX checkpoint #24.
    cfg.genesis_json = None;
    let resumed_no_flag =
        NodeRuntime::start_with_storage_options(cfg, NodeStorageConfig::default()).await?;
    assert_eq!(
        resumed_no_flag.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 24,
            replayed_fork_db_blocks: 1,
        }
    );
    for block in &blocks[25..31] {
        resumed_no_flag
            .apply_raw_block(block.to_fc_bytes()?)
            .await?;
    }
    let ship = resumed_no_flag
        .ship_archive()
        .context("missing resumed SHiP archive")?;
    assert_eq!(ship.status_v1().base.head.block_num, 31);
    for height in 1..=31u32 {
        let record = ship
            .get_block(height)
            .with_context(|| format!("missing resumed SHiP block #{height}"))?;
        assert_eq!(record.block_id, blocks[height as usize - 1].block_id()?);
        assert!(record.traces.is_some());
        assert!(record.deltas.is_some());
    }
    resumed_no_flag.shutdown();
    resumed_no_flag.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_full_savanna_handoff_preserves_mdbx_blocks_and_ship() -> Result<()> {
    use crate::ship_server::{
        GetBlocksRequestV0, GetBlocksRequestV1, ShipRequest, ShipResult, ShipWsClient,
    };

    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    cfg.ship_dir = Some(tmp.path().join("ship"));
    cfg.ship_listen = Some("127.0.0.1:0".parse()?);
    cfg.ship_retain_blocks = 0;
    cfg.finality_data_history = true;

    let mut node =
        NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default()).await?;
    assert_eq!(node.boot_mode(), &BootMode::Genesis { block_num: 1 });

    for block in &blocks[1..] {
        let height = block.block_num();
        let applied = node.apply_raw_block(block.to_fc_bytes()?).await?;
        assert_eq!(applied.block_id, block.block_id()?);
        match height {
            // Mid-legacy restart, mid-transition restart before #85 is final, and post-Savanna restart.
            20 => node = reopen_follower(node, &cfg, 19).await?,
            86 => node = reopen_follower(node, &cfg, 82).await?,
            90 => node = reopen_follower(node, &cfg, 88).await?,
            _ => {}
        }
    }

    let head = node.head_state().await?;
    assert_eq!(
        (head.block_num, head.last_irreversible_block_num),
        (100, 98)
    );
    assert_eq!(
        head.block_id.to_string(),
        "0000006411e07aa7636610826cf7e1e5cf0e4d03caa1155fabcb2825de7e91e5"
    );
    for height in 1..=100u32 {
        let raw = node
            .writer
            .provider
            .get_raw_block_by_num(height)
            .with_context(|| format!("missing block #{height} after Savanna handoff"))?;
        assert_eq!(raw, blocks[height as usize - 1].to_fc_bytes()?);
    }

    let ship = node.ship_archive().context("missing live SHiP archive")?;
    ship.flush_async().await;
    let status = ship.status_v1();
    assert_eq!(status.base.trace_begin_block, 1);
    assert_eq!(status.base.trace_end_block, 101);
    assert_eq!(status.base.chain_state_begin_block, 1);
    assert_eq!(status.base.chain_state_end_block, 101);
    assert_eq!(status.finality_data_begin_block, 85);
    assert_eq!(status.finality_data_end_block, 101);
    for height in 1..=100u32 {
        let record = ship
            .get_block(height)
            .with_context(|| format!("missing SHiP block #{height}"))?;
        assert_eq!(record.block_id, blocks[height as usize - 1].block_id()?);
        assert!(record.traces.is_some(), "missing traces at #{height}");
        assert!(record.deltas.is_some(), "missing deltas at #{height}");
        assert_eq!(record.finality_data.is_some(), height >= 85);
    }

    // Query live SHiP WebSocket across the legacy->Savanna boundary (#83..=#86).
    let (mut client, _) = ShipWsClient::connect(
        node.ship_local_addr().unwrap(),
        Duration::from_secs(5),
        4 * 1024 * 1024,
    )
    .await?;
    client
        .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 83,
                end_block_num: 87,
                max_messages_in_flight: 4,
                have_positions: vec![],
                irreversible_only: true,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        }))
        .await?;
    for height in 83..=86u32 {
        let ShipResult::GetBlocksV1(result) = client.recv_result().await? else {
            panic!("expected SHiP get_blocks response");
        };
        assert_eq!(result.base.this_block.unwrap().block_num, height);
        assert_eq!(
            result.base.block,
            Some(blocks[height as usize - 1].to_fc_bytes()?)
        );
        assert!(result.base.traces.is_some());
        assert!(result.base.deltas.is_some());
        assert_eq!(result.finality_data.is_some(), height >= 85);
    }
    client.close().await?;

    // Graceful shutdown flushes the batched Savanna LIB (#98) to MDBX; reopen verifies it.
    let node = reopen_follower(node, &cfg, 98).await?;
    assert_eq!(node.committed_lib_block_num(), 98);
    assert_eq!(node.head_state().await?, head);
    node.shutdown();
    node.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_refuses_encrypted_only_p2p_without_covering_archive() -> Result<()> {
    use crate::genesis_replay::archive::write_alcor_fixture_archive;

    let tmp = tempfile::tempdir()?;
    let (mut cfg, _) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let genesis =
        resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &cfg.spec, None)?;

    // 1. No archive + encrypted-only P2P must fail fast before seeding state.
    let err = NodeRuntime::start_with_storage_options(
        cfg.clone(),
        NodeStorageConfig {
            genesis_peer_requires_tls: true,
            ..Default::default()
        },
    )
    .await
    .err()
    .context("expected encrypted-only P2P without archive to fail")?;
    assert!(
        format!("{err:#}").contains("encrypted-only genesis P2P is unavailable"),
        "unexpected error: {err:#}"
    );
    assert!(
        !cfg.data_dir.join("blocks").exists(),
        "must fail fast before creating block log"
    );

    // 2. Short pre-Savanna archive (1..=50) + encrypted-only P2P must also refuse live P2P.
    let short_archive = tmp.path().join("short-archive");
    fs::create_dir(&short_archive)?;
    write_alcor_fixture_archive(&short_archive, &genesis, 50)?;
    cfg.data_dir = tmp.path().join("short-node");
    let err = NodeRuntime::start_with_storage_options(
        cfg.clone(),
        NodeStorageConfig {
            genesis_block_log: Some(short_archive),
            genesis_peer_requires_tls: true,
            ..Default::default()
        },
    )
    .await
    .err()
    .context("expected short pre-Savanna archive with encrypted-only P2P to fail")?;
    assert!(
        format!("{err:#}").contains("encrypted-only genesis P2P is unavailable"),
        "unexpected error: {err:#}"
    );

    // 3. Covering archive (1..=100) + encrypted-only P2P reaches Savanna cleanly.
    let full_archive = tmp.path().join("full-archive");
    fs::create_dir(&full_archive)?;
    write_alcor_fixture_archive(&full_archive, &genesis, 100)?;
    cfg.data_dir = tmp.path().join("full-node");
    cfg.p2p_listen = None;
    let node = NodeRuntime::start_with_storage_options(
        cfg,
        NodeStorageConfig {
            genesis_block_log: Some(full_archive),
            genesis_peer_requires_tls: true,
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(node.head_state().await?.block_num, 100);
    node.shutdown();
    node.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_without_peers_or_archive_fails_fast() -> Result<()> {
    use crate::genesis_replay::archive::write_alcor_fixture_archive;

    let tmp = tempfile::tempdir()?;
    let (mut cfg, _) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let genesis =
        resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &cfg.spec, None)?;
    cfg.p2p_listen = None;
    cfg.p2p_peers.clear();

    // 1. Empty p2p_peers and no p2p_listen and no archive.
    let err = NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default())
        .await
        .err()
        .context("expected sourceless legacy genesis to fail fast")?;
    assert!(
        format!("{err:#}").contains("no source for legacy genesis sync"),
        "unexpected error: {err:#}"
    );

    // 2. Transactions-only (:trx) peers cannot deliver blocks.
    cfg.data_dir = tmp.path().join("trx-only");
    cfg.p2p_peers = vec!["127.0.0.1:9876:trx".to_owned()];
    let err = NodeRuntime::start_with_storage_options(cfg.clone(), NodeStorageConfig::default())
        .await
        .err()
        .context("expected :trx-only legacy genesis to fail fast")?;
    assert!(
        format!("{err:#}").contains("no source for legacy genesis sync"),
        "unexpected error: {err:#}"
    );

    // 3. Short pre-Savanna archive (1..=50) without peers or listener.
    let short_archive = tmp.path().join("short-archive");
    fs::create_dir(&short_archive)?;
    write_alcor_fixture_archive(&short_archive, &genesis, 50)?;
    cfg.data_dir = tmp.path().join("short-no-peers");
    cfg.p2p_peers.clear();
    let err = NodeRuntime::start_with_storage_options(
        cfg,
        NodeStorageConfig {
            genesis_block_log: Some(short_archive),
            ..Default::default()
        },
    )
    .await
    .err()
    .context("expected short archive without peers or listener to fail fast")?;
    assert!(
        format!("{err:#}").contains("no source for legacy genesis sync"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fresh_hybrid_genesis_archive_interrupt_midway_resumes_cleanly() -> Result<()> {
    use crate::genesis_replay::archive::write_alcor_fixture_archive;

    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let genesis =
        resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &cfg.spec, None)?;
    let full_archive = tmp.path().join("full-archive");
    fs::create_dir(&full_archive)?;
    write_alcor_fixture_archive(&full_archive, &genesis, 100)?;

    // 1. Fresh Hybrid mount with default cutoff computes cutoff=98 upfront from 2-chain QC,
    //    writes hybrid_cutoff.toml before replay, and completes cleanly to #100.
    cfg.data_dir = tmp.path().join("hybrid-default");
    cfg.p2p_listen = None;
    let hybrid_storage = NodeStorageConfig {
        blocks_format: BlockLogFormat::Hybrid,
        blocks_spring_dir: Some(full_archive.clone()),
        ..Default::default()
    };
    let node = NodeRuntime::start_with_storage_options(cfg.clone(), hybrid_storage.clone()).await?;
    assert_eq!(node.head_state().await?.block_num, 100);
    assert_eq!(
        read_blocks_hybrid_cutoff(&cfg.data_dir.join("blocks"))?,
        Some(98)
    );
    node.shutdown();
    node.wait_stopped().await?;

    // 2. Simulate an abrupt crash mid-legacy replay at block #24 on a fresh Hybrid mount
    //    where hybrid_cutoff.toml (=98) was already written upfront before replay began.
    cfg.data_dir = tmp.path().join("hybrid-crash-midway");
    let blocks_dir = cfg.data_dir.join("blocks");
    let mdbx_dir = persistent_state_path(&cfg).unwrap();
    fs::create_dir_all(&cfg.data_dir)?;
    {
        let mut storage_init = hybrid_storage.clone();
        storage_init.blocks_hybrid_cutoff_block = Some(98);
        let resolved_profile = crate::profile_registry::ProfileRegistry::builtin_spring_only()
            .resolve_spec(&cfg.spec)?;
        let bl_cfg = runtime_block_log_config(
            &blocks_dir,
            &storage_init,
            resolved_profile.persisted_identity(cfg.chain_id),
            Some(genesis.spring_genesis.to_fc_bytes()?),
        )?;
        let _log = BlockLog::open_with_config(&blocks_dir, bl_cfg)?;
        assert_eq!(read_blocks_hybrid_cutoff(&blocks_dir)?, Some(98));

        let mut state = ChainState::open_mdbx(
            &mdbx_dir,
            DurabilityMode::Durable,
            ReversibleLimits::default(),
        )?;
        crate::genesis::seed_legacy_genesis_checkpoint_state(&mut state, &cfg.spec, &genesis)?;
        let (fork_db, _) = ForkDbStore::open_or_recover(cfg.data_dir.join("fork_db.dat"))?;
        let replay_log = BlockLog::open_with_config(
            &blocks_dir,
            BlockLogConfig::default().with_read_only(true),
        )?;
        let mut follower = LegacyFollower::open_with_ship(
            state,
            cfg.spec.clone(),
            cfg.engine,
            None,
            fork_db,
            None,
            None,
            &mut |_, _, _| Ok(()),
        )?;
        for block in &blocks[1..25] {
            let raw = block.to_fc_bytes()?;
            follower.push(block, &raw, &mut |entry, _| {
                let stored = replay_log
                    .get_raw_block_by_num(entry.block_num)?
                    .context("missing Spring prefix block")?;
                ensure!(stored == entry.raw_signed_block);
                Ok(())
            })?;
        }
        assert_eq!(follower.lib().0, 24);
    }

    // Restart on the interrupted Hybrid directory: must resume from MDBX checkpoint #24
    // (never bricked, never restarting at #1) and complete through Savanna #100.
    let resumed =
        NodeRuntime::start_with_storage_options(cfg.clone(), hybrid_storage.clone()).await?;
    assert_eq!(
        resumed.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 24,
            replayed_fork_db_blocks: 14,
        }
    );
    let head = resumed.head_state().await?;
    assert_eq!(
        (head.block_num, head.last_irreversible_block_num),
        (100, 98)
    );
    resumed.shutdown();
    resumed.wait_stopped().await?;

    // 3. Explicit legacy-range cutoff (=20) with a short archive (1..=25) writes verified blocks
    //    21..=24 into the NativeV2 tail inside the replay loop, then resumes WITHOUT --genesis-json.
    let short_archive = tmp.path().join("short-archive-25");
    fs::create_dir(&short_archive)?;
    write_alcor_fixture_archive(&short_archive, &genesis, 25)?;
    cfg.data_dir = tmp.path().join("hybrid-explicit-cutoff");
    cfg.p2p_listen = Some("127.0.0.1:0".parse()?);
    let explicit_storage = NodeStorageConfig {
        blocks_format: BlockLogFormat::Hybrid,
        blocks_spring_dir: Some(short_archive),
        blocks_hybrid_cutoff_block: Some(20),
        ..Default::default()
    };
    let partial =
        NodeRuntime::start_with_storage_options(cfg.clone(), explicit_storage.clone()).await?;
    assert_eq!(partial.head_state().await?.block_num, 25);
    assert_eq!(partial.committed_lib_block_num(), 24);
    assert_eq!(partial.block_log_last_block_num(), 24);
    partial.shutdown();
    partial.wait_stopped().await?;

    cfg.genesis_json = None;
    let continued = NodeRuntime::start_with_storage_options(cfg, explicit_storage).await?;
    assert_eq!(
        continued.boot_mode(),
        &BootMode::Resumed {
            backend: "mdbx",
            checkpoint_block_num: 24,
            replayed_fork_db_blocks: 1,
        }
    );
    for block in &blocks[25..] {
        continued.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    let final_head = continued.head_state().await?;
    assert_eq!(
        (final_head.block_num, final_head.last_irreversible_block_num),
        (100, 98)
    );
    continued.shutdown();
    continued.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_archive_handoff_allows_producer_and_api_config() -> Result<()> {
    use crate::genesis_replay::archive::write_alcor_fixture_archive;

    let tmp = tempfile::tempdir()?;
    let (mut cfg, _) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let genesis =
        resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &cfg.spec, None)?;
    let full_archive = tmp.path().join("full-archive");
    fs::create_dir(&full_archive)?;
    write_alcor_fixture_archive(&full_archive, &genesis, 100)?;

    // 1. Covering archive (1..=100) advances directly to Savanna handoff, so producer,
    //    producer API, irreversible read mode, account queries, and commitment hook all work.
    cfg.data_dir = tmp.path().join("savanna-producer");
    cfg.p2p_listen = None;
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    cfg.state_commitment_hook = true;
    let prod_cfg = ProducerNodeConfig {
        producer_names: vec![Name::from_str("eosio")?],
        enable_producer_api: true,
        enable_production_loop: false,
        http_read_mode: HttpReadMode::Irreversible,
        enable_account_queries: true,
        ..Default::default()
    };
    let node = NodeRuntime::start_with_producer_and_storage(
        cfg.clone(),
        prod_cfg.clone(),
        NodeStorageConfig {
            genesis_block_log: Some(full_archive),
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(node.head_state().await?.block_num, 100);
    assert!(node.writer.savanna_head().is_some());
    assert!(node.account_query_index_stats().is_some());
    assert!(node.latest_state_commitment().is_some());
    node.shutdown();
    node.wait_stopped().await?;

    // 2. Short pre-Savanna archive (1..=50) still rejects producer config before entering
    //    the live legacy follower loop.
    let short_archive = tmp.path().join("short-archive");
    fs::create_dir(&short_archive)?;
    write_alcor_fixture_archive(&short_archive, &genesis, 50)?;
    cfg.data_dir = tmp.path().join("legacy-producer-rejected");
    cfg.p2p_listen = Some("127.0.0.1:0".parse()?);
    let err = NodeRuntime::start_with_producer_and_storage(
        cfg,
        prod_cfg,
        NodeStorageConfig {
            genesis_block_log: Some(short_archive),
            ..Default::default()
        },
    )
    .await
    .err()
    .context("expected pre-Savanna legacy archive with producer config to fail")?;
    assert!(
        format!("{err:#}").contains("legacy DPoS is follower-only"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_p2p_only_supports_hybrid_ship_on_first_boot() -> Result<()> {
    use crate::genesis_replay::archive::write_alcor_fixture_archive;

    let tmp = tempfile::tempdir()?;
    let (mut seed_cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Redb)?;
    let genesis =
        resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &seed_cfg.spec, None)?;
    let archive = tmp.path().join("spring-blocks");
    fs::create_dir(&archive)?;
    write_alcor_fixture_archive(&archive, &genesis, 100)?;

    // Build a read-only Spring SHiP directory covering #1..=#100.
    let spring_ship = tmp.path().join("spring-ship");
    seed_cfg.data_dir = tmp.path().join("seed-node");
    seed_cfg.p2p_listen = None;
    seed_cfg.ship_dir = Some(spring_ship.clone());
    seed_cfg.ship_retain_blocks = 0;
    seed_cfg.finality_data_history = true;
    let seed = NodeRuntime::start_with_storage_options(
        seed_cfg,
        NodeStorageConfig {
            genesis_block_log: Some(archive),
            ship_format: ShipStorageFormat::Spring,
            ship_trace_history: true,
            ship_chain_state_history: true,
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(seed.head_state().await?.block_num, 100);
    seed.shutdown();
    seed.wait_stopped().await?;

    // Now boot a brand-new P2P-only legacy node (NO genesis_block_log) with Hybrid SHiP
    // mounted at cutoff=85, apply #2..=#100 live (including a mid-legacy restart at #25),
    // and verify seamless Hybrid SHiP continuity across the Spring->NativeV2 boundary.
    let (mut cfg, _) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    cfg.data_dir = tmp.path().join("p2p-hybrid-ship-node");
    cfg.ship_dir = Some(tmp.path().join("hybrid-ship"));
    cfg.ship_retain_blocks = 0;
    cfg.finality_data_history = true;
    let hybrid_ship_storage = NodeStorageConfig {
        ship_format: ShipStorageFormat::Hybrid,
        ship_spring_dir: Some(spring_ship),
        ship_hybrid_cutoff_block: Some(85),
        ship_trace_history: true,
        ship_chain_state_history: true,
        ..Default::default()
    };

    let mut node =
        NodeRuntime::start_with_storage_options(cfg.clone(), hybrid_ship_storage.clone()).await?;
    assert_eq!(node.boot_mode(), &BootMode::Genesis { block_num: 1 });
    for block in &blocks[1..25] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    node.shutdown();
    node.wait_stopped().await?;

    // Restart mid-legacy with the same Hybrid SHiP directory and sync through Savanna #100.
    node =
        NodeRuntime::start_with_storage_options(cfg.clone(), hybrid_ship_storage.clone()).await?;
    assert!(matches!(
        node.boot_mode(),
        BootMode::Resumed {
            checkpoint_block_num: 24,
            ..
        }
    ));
    for block in &blocks[25..] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    let head = node.head_state().await?;
    assert_eq!(
        (head.block_num, head.last_irreversible_block_num),
        (100, 98)
    );
    let ship = node.ship_archive().context("missing live Hybrid SHiP")?;
    ship.flush_async().await;
    let status = ship.status_v1();
    assert_eq!(status.base.trace_begin_block, 1);
    assert_eq!(status.base.trace_end_block, 101);
    assert_eq!(status.base.chain_state_begin_block, 1);
    assert_eq!(status.base.chain_state_end_block, 101);
    assert_eq!(status.finality_data_begin_block, 85);
    assert_eq!(status.finality_data_end_block, 101);
    for height in [1u32, 24, 84, 85, 86, 100] {
        let rec = ship
            .get_block(height)
            .with_context(|| format!("missing Hybrid SHiP block #{height}"))?;
        assert_eq!(rec.block_id, blocks[height as usize - 1].block_id()?);
        assert!(rec.traces.is_some());
        assert!(rec.deltas.is_some());
    }
    node.shutdown();
    node.wait_stopped().await?;

    // Final restart in Savanna enforces cutoff (85) <= committed_lib (98) cleanly.
    let reopened = NodeRuntime::start_with_storage_options(cfg, hybrid_ship_storage).await?;
    assert_eq!(reopened.committed_lib_block_num(), 98);
    reopened.shutdown();
    reopened.wait_stopped().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_block_log_overlap_rejects_mismatched_raw_bytes_same_id() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let blocks_dir = cfg.data_dir.join("blocks");
    fs::create_dir_all(&cfg.data_dir)?;

    // Pre-populate BlockLog #1..=#5 where block #5 has the exact same BlockHeader (and hence
    // identical block_id) as canonical Alcor block #5, but a corrupted producer_signature byte.
    let mut log = BlockLog::open_with_config(&blocks_dir, BlockLogConfig::default())?;
    for block in &blocks[0..4] {
        let raw = block.to_fc_bytes()?;
        log.append_raw_with_sync(block.block_num(), block.block_id()?, &raw, false)?;
    }
    let mut forged = blocks[4].clone();
    let WireSignature::K1(mut sig) = forged.signed_header.producer_signature else {
        anyhow::bail!("expected K1 signature on Alcor block #5");
    };
    sig[10] ^= 0xFF;
    forged.signed_header.producer_signature = WireSignature::K1(sig);
    assert_eq!(forged.block_id()?, blocks[4].block_id()?);
    let forged_raw = forged.to_fc_bytes()?;
    assert_ne!(forged_raw, blocks[4].to_fc_bytes()?);
    log.append_raw_with_sync(5, forged.block_id()?, &forged_raw, true)?;

    // Direct check on overlap comparison: identical block_id with different raw bytes must fail.
    let canonical_raw = blocks[4].to_fc_bytes()?;
    let canonical_entry = ForkDbEntry {
        block_num: 5,
        block_id: blocks[4].block_id()?,
        previous_id: blocks[4].signed_header.header.previous,
        raw_signed_block: canonical_raw,
    };
    let overlap_err = legacy_writer::verify_or_append_block_log(&mut log, &canonical_entry, false)
        .err()
        .context("expected verify_or_append_block_log to reject altered raw bytes with same id")?;
    assert!(
        format!("{overlap_err:#}")
            .contains("existing block log disagrees with legacy replay at #5"),
        "unexpected overlap error: {overlap_err:#}"
    );
    drop(log);

    // Booting from legacy genesis must fail when replaying the forged block #5 from BlockLog
    // (or via archive overlap) rather than accepting matching block IDs with altered raw bytes.
    cfg.p2p_listen = Some("127.0.0.1:0".parse()?);
    let err = NodeRuntime::start_with_storage_options(cfg, NodeStorageConfig::default())
        .await
        .err()
        .context("expected forged raw block bytes at overlap #5 to fail")?;
    assert!(
        format!("{err:#}").contains("replaying finalized DPoS block #5")
            || format!("{err:#}").contains("disagrees"),
        "unexpected error: {err:#}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_genesis_archive_replay_batches_commits_and_reports_throughput() -> Result<()> {
    use crate::genesis_replay::archive::write_alcor_fixture_archive;

    let tmp = tempfile::tempdir()?;
    let (mut cfg, _) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    let genesis =
        resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &cfg.spec, None)?;
    let archive = tmp.path().join("alcor-archive");
    fs::create_dir(&archive)?;
    write_alcor_fixture_archive(&archive, &genesis, 100)?;
    cfg.p2p_listen = None;

    for (label, with_ship, hybrid) in [
        ("native-no-ship", false, false),
        ("native-with-ship", true, false),
        ("hybrid-no-ship", false, true),
    ] {
        cfg.data_dir = tmp.path().join(label);
        cfg.ship_dir = with_ship.then(|| tmp.path().join(format!("{label}-ship")));
        cfg.finality_data_history = with_ship;
        let storage = if hybrid {
            NodeStorageConfig {
                blocks_format: BlockLogFormat::Hybrid,
                blocks_spring_dir: Some(archive.clone()),
                ..Default::default()
            }
        } else {
            NodeStorageConfig {
                genesis_block_log: Some(archive.clone()),
                ..Default::default()
            }
        };
        let started = Instant::now();
        let node = NodeRuntime::start_with_storage_options(cfg.clone(), storage).await?;
        let elapsed = started.elapsed();
        let head = node.head_state().await?;
        assert_eq!(
            (head.block_num, head.last_irreversible_block_num),
            (100, 98)
        );
        let bps = 99.0 / elapsed.as_secs_f64().max(1e-6);
        eprintln!(
            "[legacy-archive-bench] {label}: 99 blocks in {:.1} ms ({:.1} blocks/s)",
            elapsed.as_secs_f64() * 1000.0,
            bps
        );
        node.shutdown();
        node.wait_stopped().await?;
    }
    Ok(())
}

/// POSTs `body` to `/v1/chain/{path}` and returns the status and the JSON body.
async fn post_chain_api(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    body: serde_json::Value,
) -> Result<(u16, serde_json::Value)> {
    let resp = client
        .post(format!("{base}/{path}"))
        .json(&body)
        .send()
        .await?;
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    Ok((status, serde_json::from_str(&text).unwrap_or_default()))
}

/// Checks that every chain-state read endpoint succeeds at `expected_head` on a legacy DPoS
/// node in `head` mode (no 503s, `get_account` reports reversible `expected_head`, legacy
/// producer schedule and empty finalizer info match Spring).
async fn assert_legacy_head_chain_reads_ok(
    client: &reqwest::Client,
    base: &str,
    expected_head: u32,
) -> Result<()> {
    let eosio = || serde_json::json!({ "account_name": "eosio" });

    let (status, info) = post_chain_api(client, base, "get_info", serde_json::json!({})).await?;
    assert_eq!(status, 200, "{info}");
    assert_eq!(
        info["head_block_num"], expected_head,
        "get_info reports the writer's head"
    );

    let (status, account) = post_chain_api(client, base, "get_account", eosio()).await?;
    assert_eq!(status, 200, "{account}");
    assert_eq!(
        account["head_block_num"], expected_head,
        "head-mode state reads come from reversible head"
    );

    let (status, abi) = post_chain_api(client, base, "get_abi", eosio()).await?;
    assert_eq!(status, 200, "{abi}");
    assert!(
        abi["abi"]["actions"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "{abi}"
    );

    let (status, code_hash) = post_chain_api(client, base, "get_code_hash", eosio()).await?;
    assert_eq!(status, 200, "{code_hash}");
    let (status, raw_code_and_abi) =
        post_chain_api(client, base, "get_raw_code_and_abi", eosio()).await?;
    assert_eq!(status, 200, "{raw_code_and_abi}");

    let (status, rows) = post_chain_api(
        client,
        base,
        "get_table_rows",
        serde_json::json!({ "code": "eosio", "scope": "eosio", "table": "abihash", "json": true, "limit": -1 }),
    )
    .await?;
    assert_eq!(status, 200, "{rows}");

    let (status, scopes) = post_chain_api(
        client,
        base,
        "get_table_by_scope",
        serde_json::json!({ "code": "eosio", "limit": 10 }),
    )
    .await?;
    assert_eq!(status, 200, "{scopes}");

    let (status, schedule) =
        post_chain_api(client, base, "get_producer_schedule", serde_json::json!({})).await?;
    assert_eq!(status, 200, "{schedule}");
    assert_eq!(
        schedule["active"]["producers"][0]["producer_name"], "eosio",
        "{schedule}"
    );
    // Spring's legacy `pending_producers()` is never null: after the genesis schedule's
    // promotion it keeps version 0 with an empty producer list.
    assert_eq!(
        schedule["pending"],
        serde_json::json!({ "version": 0, "producers": [] }),
        "{schedule}"
    );
    assert!(schedule["proposed"].is_null(), "{schedule}");

    let (status, finalizers) =
        post_chain_api(client, base, "get_finalizer_info", serde_json::json!({})).await?;
    assert_eq!(status, 200, "{finalizers}");
    assert_eq!(
        finalizers,
        serde_json::json!({
            "active_finalizer_policy": null,
            "pending_finalizer_policy": null,
            "last_tracked_votes": []
        })
    );

    let (status, params) = post_chain_api(
        client,
        base,
        "get_consensus_parameters",
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(status, 200, "{params}");

    let (status, features) = post_chain_api(
        client,
        base,
        "get_activated_protocol_features",
        serde_json::json!({ "limit": 10 }),
    )
    .await?;
    assert_eq!(status, 200, "{features}");

    let (status, balance) = post_chain_api(
        client,
        base,
        "get_currency_balance",
        serde_json::json!({ "code": "eosio.token", "account": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{balance}");

    let (status, stats) = post_chain_api(
        client,
        base,
        "get_currency_stats",
        serde_json::json!({ "code": "eosio.token", "symbol": "EOS" }),
    )
    .await?;
    assert_eq!(status, 200, "{stats}");

    let (status, producers) = post_chain_api(
        client,
        base,
        "get_producers",
        serde_json::json!({ "json": false, "limit": 10 }),
    )
    .await?;
    assert_eq!(status, 200, "{producers}");

    let (status, keys) = post_chain_api(
        client,
        base,
        "get_required_keys",
        serde_json::json!({ "transaction": {}, "available_keys": [] }),
    )
    .await?;
    assert_eq!(status, 200, "{keys}");
    Ok(())
}

/// Before and after the Savanna switch, a `head`-mode node serves all chain-state reads from
/// the writer's reversible head (not LIB): `get_account` reports `head_block_num == head`,
/// `get_producer_schedule` reports the legacy schedule, `get_finalizer_info` is empty before
/// Savanna, and all 14 read endpoints plus `get_required_keys` answer 200 seamlessly across
/// the handoff.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_head_mode_reads_reversible_head_across_the_savanna_switch() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    let node = NodeRuntime::start_with_producer_and_storage(
        cfg,
        ProducerNodeConfig::default(),
        NodeStorageConfig::default(),
    )
    .await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();
    let eosio = || serde_json::json!({ "account_name": "eosio" });

    for block in &blocks[1..60] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let head = node.head_state().await?.block_num;
    let lib = node.committed_lib_block_num();
    assert!(lib < head, "LIB {lib} must trail head {head}");

    assert_legacy_head_chain_reads_ok(&client, &base, head).await?;

    for block in &blocks[60..] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(
        node.writer.savanna_head().is_some(),
        "crossed the Savanna switch"
    );
    let head = node.head_state().await?.block_num;
    let (status, account) = post_chain_api(&client, &base, "get_account", eosio()).await?;
    assert_eq!(status, 200, "{account}");
    assert_eq!(
        account["head_block_num"], head,
        "after the switch reads continue to come from head"
    );
    let (status, keys) = post_chain_api(
        &client,
        &base,
        "get_required_keys",
        serde_json::json!({ "transaction": {}, "available_keys": [] }),
    )
    .await?;
    assert_eq!(status, 200, "{keys}");

    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// The `mem` storage backend serves all legacy DPoS chain-state reads from the writer's
/// reversible head without 503s (it no longer depends on a finalized snapshot read view).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_mem_backend_serves_chain_state_reads_without_503() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mem)?;
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    let node = NodeRuntime::start_with_producer_and_storage(
        cfg,
        ProducerNodeConfig::default(),
        NodeStorageConfig::default(),
    )
    .await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();

    for block in &blocks[1..60] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let head = node.head_state().await?.block_num;
    let lib = node.committed_lib_block_num();
    assert!(lib < head, "LIB {lib} must trail head {head}");

    assert_legacy_head_chain_reads_ok(&client, &base, head).await?;

    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// `[http] read_mode = "irreversible"` starts on a legacy DPoS chain and serves chain reads,
/// including `get_info`, from the last irreversible block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_irreversible_mode_starts_and_reads_finalized_state() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    let prod_cfg = ProducerNodeConfig {
        http_read_mode: HttpReadMode::Irreversible,
        ..Default::default()
    };
    let node =
        NodeRuntime::start_with_producer_and_storage(cfg, prod_cfg, NodeStorageConfig::default())
            .await?;
    for block in &blocks[1..60] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let lib = node.committed_lib_block_num();
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();

    let (status, info) = post_chain_api(&client, &base, "get_info", serde_json::json!({})).await?;
    assert_eq!(status, 200, "{info}");
    assert_eq!(
        info["head_block_num"], lib,
        "irreversible get_info reports LIB as head"
    );
    let (status, account) = post_chain_api(
        &client,
        &base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{account}");
    assert_eq!(account["head_block_num"], lib);
    let (status, schedule) = post_chain_api(
        &client,
        &base,
        "get_producer_schedule",
        serde_json::json!({}),
    )
    .await?;
    assert_eq!(status, 200, "{schedule}");
    assert_eq!(schedule["active"]["producers"][0]["producer_name"], "eosio");
    assert_eq!(
        schedule["pending"],
        serde_json::json!({ "version": 0, "producers": [] }),
        "{schedule}"
    );
    let (status, finalizers) =
        post_chain_api(&client, &base, "get_finalizer_info", serde_json::json!({})).await?;
    assert_eq!(status, 200, "{finalizers}");
    assert!(
        finalizers["active_finalizer_policy"].is_null(),
        "{finalizers}"
    );

    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Transactions before the Savanna switch
// ---------------------------------------------------------------------------

/// A signed transaction with one `eosio::newaccount` action per name in `names`, bound to
/// block `tapos` and expiring `expires_in_sec` after it (negative: already expired). `owner`
/// is the key the new accounts get; `signer` signs for `eosio@active`.
pub(super) fn newaccount_trx(
    chain_id: Checksum256,
    timing: &TimingSpec,
    tapos: &BlockHeader,
    owner: &antelope_crypto::PrivateKey,
    signer: &antelope_crypto::PrivateKey,
    names: &[&str],
    expires_in_sec: i64,
) -> Result<PackedTransaction> {
    let actions = newaccount_actions(owner, names)?;
    signed_trx(chain_id, timing, tapos, signer, actions, expires_in_sec)
}

/// One `eosio::newaccount` action per name in `names`, authorized by `eosio@active`. `owner`
/// is the key the new accounts get.
pub(super) fn newaccount_actions(
    owner: &antelope_crypto::PrivateKey,
    names: &[&str],
) -> Result<Vec<antelope_primitives::Action>> {
    let eosio = Name::from_str("eosio")?;
    let authority = antelope_chain::Authority {
        threshold: 1,
        keys: vec![antelope_primitives::KeyWeight {
            key: owner.public_key(),
            weight: 1,
        }],
        accounts: Vec::new(),
        waits: Vec::new(),
    };
    let mut actions = Vec::new();
    for name in names {
        let mut data = eosio.to_fc_bytes()?;
        data.extend(Name::from_str(name)?.to_fc_bytes()?);
        data.extend(authority.to_fc_bytes()?);
        data.extend(authority.to_fc_bytes()?);
        actions.push(antelope_primitives::Action {
            account: eosio,
            name: Name::from_str("newaccount")?,
            authorization: vec![antelope_primitives::PermissionLevel {
                actor: eosio,
                permission: Name::from_str("active")?,
            }],
            data,
        });
    }
    Ok(actions)
}

/// A transaction of `actions` signed by `signer`, bound to block `tapos` and expiring
/// `expires_in_sec` after it (negative: already expired).
pub(super) fn signed_trx(
    chain_id: Checksum256,
    timing: &TimingSpec,
    tapos: &BlockHeader,
    signer: &antelope_crypto::PrivateKey,
    actions: Vec<antelope_primitives::Action>,
    expires_in_sec: i64,
) -> Result<PackedTransaction> {
    let tapos_id = tapos.block_id()?;
    let tapos_sec = timing.slot_to_timestamp_us(tapos.timestamp)? / 1_000_000;
    let trx = antelope_primitives::Transaction {
        header: antelope_primitives::TransactionHeader {
            expiration: u32::try_from(tapos_sec + expires_in_sec)?,
            ref_block_num: tapos.block_num() as u16,
            ref_block_prefix: u32::from_le_bytes(tapos_id.as_bytes()[8..12].try_into()?),
            max_net_usage_words: antelope_primitives::VarUint32(0),
            max_cpu_usage_ms: 0,
            delay_sec: antelope_primitives::VarUint32(0),
        },
        context_free_actions: Vec::new(),
        actions,
        transaction_extensions: Vec::new(),
    };
    let signature = signer.sign_digest(&trx.sig_digest(&chain_id, &[])?)?;
    Ok(PackedTransaction::from_signed_transaction(
        &antelope_primitives::SignedTransaction {
            transaction: trx,
            signatures: vec![signature],
            context_free_data: Vec::new(),
        },
        antelope_primitives::CompressionType::None,
    )?)
}

/// A legacy DPoS chain started from a genesis whose key the test holds, so that it can sign
/// transactions as `eosio`. `eosio` signs every block.
struct OwnChain {
    key: antelope_crypto::PrivateKey,
    spec: ChainSpec,
    genesis_json: String,
    parent: BlockHeader,
    /// Ids of every block so far: the leaves of the block-id Merkle tree.
    history: Vec<Checksum256>,
    pending_schedule_hash: Checksum256,
    /// Actions executed so far besides one `onblock` per block.
    user_actions: u64,
}

impl OwnChain {
    fn new() -> Result<Self> {
        let key = antelope_crypto::PrivateKey::from_k1_bytes([7; 32])?;
        let mut spec =
            ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
        let spring = crate::block_log_spring::SpringGenesisState {
            initial_timestamp_us: 1_735_689_600_000_000,
            initial_key: key.public_key(),
            initial_configuration: Default::default(),
        };
        spec.network.chain_id = spring.compute_chain_id()?;
        let genesis_json = serde_json::json!({
            "initial_timestamp": "2025-01-01T00:00:00.000",
            "initial_key": antelope_crypto::format_ecdsa_public_key(&spring.initial_key)?,
            "initial_configuration": {}
        })
        .to_string();
        let genesis = resolve_legacy_spring_genesis(&genesis_json, &spec, None)?;
        Ok(Self {
            key,
            spec,
            genesis_json,
            parent: genesis.header,
            history: vec![genesis.genesis_block_id],
            pending_schedule_hash: genesis.pending_schedule_hash,
            user_actions: 0,
        })
    }

    fn chain_id(&self) -> Checksum256 {
        self.spec.network.chain_id
    }

    /// Starts a node on this chain's genesis with the chain API and a P2P listener.
    async fn start_node(
        &self,
        root: &Path,
        customize: impl FnOnce(&mut NodeRuntimeConfig),
    ) -> Result<NodeRuntimeHandle> {
        self.start_node_with(root, |cfg, _, _| customize(cfg)).await
    }

    /// Starts a node on this chain's genesis with full customization over node, producer, and
    /// storage configs.
    async fn start_node_with(
        &self,
        root: &Path,
        customize: impl FnOnce(&mut NodeRuntimeConfig, &mut ProducerNodeConfig, &mut NodeStorageConfig),
    ) -> Result<NodeRuntimeHandle> {
        fs::create_dir_all(root)?;
        let genesis_json = root.join("genesis.json");
        fs::write(&genesis_json, &self.genesis_json)?;
        let mut cfg = test_config(root.join("node"), ReplayBackendKind::Mdbx);
        cfg.spec = self.spec.clone();
        cfg.chain_id = self.chain_id();
        cfg.snapshot = None;
        cfg.genesis_json = Some(genesis_json);
        cfg.p2p_listen = Some("127.0.0.1:0".parse()?);
        cfg.http_listen = Some("127.0.0.1:0".parse()?);
        let mut producer_cfg = ProducerNodeConfig::default();
        let mut storage_cfg = NodeStorageConfig::default();
        customize(&mut cfg, &mut producer_cfg, &mut storage_cfg);
        NodeRuntime::start_with_producer_and_storage(cfg, producer_cfg, storage_cfg).await
    }

    /// Builds a block carrying `trxs` whose user actions have explicit `user_receipts`.
    fn block_with_receipts(
        &mut self,
        slots: u32,
        trxs: &[(
            &PackedTransaction,
            antelope_primitives::TransactionReceiptHeader,
        )],
        user_receipts: &[antelope_primitives::ActionReceipt],
    ) -> Result<SignedBlock> {
        use antelope_crypto::{LegacyMerkle, MerkleTree, sha256_pair};
        let eosio = antelope_chain::EOSIO_ACCOUNT;
        let previous = self.parent.block_id()?;
        let onblock = antelope_chain::build_onblock_transaction(&self.parent, false, 0, &previous)?;
        let first_sequence = self.history.len() as u64 + self.user_actions;
        let mut receipt_digests = Vec::with_capacity(1 + user_receipts.len());
        receipt_digests.push(
            antelope_primitives::ActionReceipt {
                receiver: eosio,
                act_digest: onblock.actions[0].digest_legacy()?,
                global_sequence: first_sequence,
                recv_sequence: first_sequence,
                auth_sequence: [(eosio, first_sequence)].into(),
                code_sequence: antelope_primitives::VarUint32(0),
                abi_sequence: antelope_primitives::VarUint32(0),
            }
            .digest_legacy()?,
        );
        for receipt in user_receipts {
            receipt_digests.push(receipt.digest_legacy()?);
        }
        let mut transactions = Vec::with_capacity(trxs.len());
        for (packed, header) in trxs {
            transactions.push(antelope_primitives::TransactionReceipt {
                header: *header,
                trx: antelope_primitives::TransactionReceiptTrx::Packed(Box::new(
                    (*packed).clone(),
                )),
            });
        }
        let mut block = SignedBlock {
            signed_header: antelope_primitives::SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(self.parent.timestamp.as_u32() + slots),
                    producer: eosio,
                    previous,
                    confirmed: 0,
                    action_mroot: LegacyMerkle.root(&receipt_digests),
                    ..Default::default()
                },
                producer_signature: WireSignature::K1([0; 65]),
            },
            transactions,
            block_extensions: Vec::new(),
        };
        block.signed_header.header.transaction_mroot = block.compute_transaction_mroot()?;
        let header = &block.signed_header.header;
        let digest = sha256_pair(
            &sha256_pair(&header.digest()?, &LegacyMerkle.root(&self.history)),
            &self.pending_schedule_hash,
        );
        block.signed_header.producer_signature = self.key.sign_digest(&digest)?;
        self.user_actions += user_receipts.len() as u64;
        self.history.push(header.block_id()?);
        self.parent = header.clone();
        Ok(block)
    }

    /// The next block on `self.parent`, `slots` after it, carrying `trxs`: each a transaction
    /// of one `eosio` action with the receipt header its speculative trace reported.
    fn block_with(
        &mut self,
        slots: u32,
        trxs: &[(
            &PackedTransaction,
            antelope_primitives::TransactionReceiptHeader,
        )],
    ) -> Result<SignedBlock> {
        use antelope_crypto::{LegacyMerkle, MerkleTree, sha256_pair};
        let eosio = antelope_chain::EOSIO_ACCOUNT;
        let previous = self.parent.block_id()?;
        let onblock = antelope_chain::build_onblock_transaction(&self.parent, false, 0, &previous)?;
        let first_sequence = self.history.len() as u64 + self.user_actions;
        let mut receipt_digests = Vec::new();
        let mut transactions = Vec::new();
        let user_actions = trxs
            .iter()
            .map(|(packed, _)| Ok(packed.unpack_transaction()?.actions))
            .collect::<Result<Vec<_>>>()?;
        let actions = onblock.actions.iter().chain(user_actions.iter().flatten());
        for (sequence, action) in (first_sequence..).zip(actions) {
            receipt_digests.push(
                antelope_primitives::ActionReceipt {
                    receiver: eosio,
                    act_digest: action.digest_legacy()?,
                    global_sequence: sequence,
                    recv_sequence: sequence,
                    auth_sequence: [(eosio, sequence)].into(),
                    code_sequence: antelope_primitives::VarUint32(0),
                    abi_sequence: antelope_primitives::VarUint32(0),
                }
                .digest_legacy()?,
            );
        }
        for (packed, header) in trxs {
            transactions.push(antelope_primitives::TransactionReceipt {
                header: *header,
                trx: antelope_primitives::TransactionReceiptTrx::Packed(Box::new(
                    (*packed).clone(),
                )),
            });
        }
        let mut block = SignedBlock {
            signed_header: antelope_primitives::SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(self.parent.timestamp.as_u32() + slots),
                    producer: eosio,
                    previous,
                    confirmed: 0,
                    action_mroot: LegacyMerkle.root(&receipt_digests),
                    ..Default::default()
                },
                producer_signature: WireSignature::K1([0; 65]),
            },
            transactions,
            block_extensions: Vec::new(),
        };
        block.signed_header.header.transaction_mroot = block.compute_transaction_mroot()?;
        let header = &block.signed_header.header;
        let digest = sha256_pair(
            &sha256_pair(&header.digest()?, &LegacyMerkle.root(&self.history)),
            &self.pending_schedule_hash,
        );
        block.signed_header.producer_signature = self.key.sign_digest(&digest)?;
        self.user_actions += user_actions.iter().map(Vec::len).sum::<usize>() as u64;
        self.history.push(header.block_id()?);
        self.parent = header.clone();
        Ok(block)
    }

    /// The next empty block, one slot after `self.parent`.
    fn block(&mut self) -> Result<SignedBlock> {
        self.block_with(1, &[])
    }

    /// Applies `count` new empty blocks to every node in `nodes`.
    async fn advance(&mut self, nodes: &[&NodeRuntimeHandle], count: usize) -> Result<()> {
        for _ in 0..count {
            let raw = self.block()?.to_fc_bytes()?;
            for node in nodes {
                node.apply_raw_block(raw.clone()).await?;
            }
        }
        Ok(())
    }

    /// A transaction creating `names`, valid at the chain's head, signed by the genesis key.
    fn trx(&self, names: &[&str]) -> Result<PackedTransaction> {
        newaccount_trx(
            self.chain_id(),
            &self.spec.timing,
            &self.parent,
            &self.key,
            &self.key,
            names,
            30,
        )
    }

    /// An unsigned transaction of `actions`, valid at the chain's head.
    fn read_only_trx(
        &self,
        actions: Vec<antelope_primitives::Action>,
    ) -> Result<PackedTransaction> {
        let mut packed = signed_trx(
            self.chain_id(),
            &self.spec.timing,
            &self.parent,
            &self.key,
            actions,
            30,
        )?;
        packed.signatures.clear();
        Ok(packed)
    }

    /// A second chain that shares this one's blocks so far, to build another branch on.
    fn fork(&self) -> Result<Self> {
        Ok(Self {
            key: antelope_crypto::PrivateKey::from_k1_bytes([7; 32])?,
            spec: self.spec.clone(),
            genesis_json: self.genesis_json.clone(),
            parent: self.parent.clone(),
            history: self.history.clone(),
            pending_schedule_hash: self.pending_schedule_hash,
            user_actions: self.user_actions,
        })
    }

    /// As [`Self::trx`], signed by a key that authorizes nothing.
    fn unauthorized_trx(&self, names: &[&str]) -> Result<PackedTransaction> {
        let stranger = antelope_crypto::PrivateKey::from_k1_bytes([9; 32])?;
        newaccount_trx(
            self.chain_id(),
            &self.spec.timing,
            &self.parent,
            &self.key,
            &stranger,
            names,
            30,
        )
    }

    /// As [`Self::trx`], already expired at the chain's head.
    fn expired_trx(&self, names: &[&str]) -> Result<PackedTransaction> {
        newaccount_trx(
            self.chain_id(),
            &self.spec.timing,
            &self.parent,
            &self.key,
            &self.key,
            names,
            -1,
        )
    }
}

/// The JSON body of a `packed_transaction` for the chain API.
fn packed_json(packed: &PackedTransaction) -> Result<serde_json::Value> {
    let signatures = packed
        .signatures
        .iter()
        .map(|sig| crate::http_api::format_wire_signature(sig).map_err(|e| anyhow!("{e:?}")))
        .collect::<Result<Vec<_>>>()?;
    Ok(serde_json::json!({
        "signatures": signatures,
        "compression": "none",
        "packed_context_free_data": "",
        "packed_trx": hex::encode(&packed.packed_trx),
    }))
}

fn trx_id(packed: &PackedTransaction) -> Result<String> {
    Ok(packed.unpack_transaction()?.id()?.to_string())
}

/// The `packed_transaction` net message carrying `packed`.
fn trx_frame(packed: &PackedTransaction) -> Result<Vec<u8>> {
    let mut payload = vec![8u8];
    payload.extend(packed.to_fc_bytes()?);
    Ok(payload)
}

/// The size of the next transaction the node relays to `peer`, or `None` when it relays
/// none within `wait`.
async fn next_relayed_trx(peer: &mut tokio::net::TcpStream, wait: Duration) -> Option<usize> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        match read_msg(peer, left).await {
            Some(crate::p2p::NetMessage::PackedTransaction { raw_len }) => return Some(raw_len),
            Some(_) => {}
            None => return None,
        }
    }
}

/// The Spring error code of a failed chain API call.
fn error_code(body: &serde_json::Value) -> u64 {
    body["error"]["code"].as_u64().unwrap_or(0)
}

/// SHA-256 of a snapshot of the node's head state.
async fn head_state_digest(node: &NodeRuntimeHandle, path: PathBuf) -> Result<Checksum256> {
    Ok(node
        .writer
        .export_snapshot(Some(path))
        .await?
        .uncompressed_sha256)
}

/// Before the Savanna switch the node runs HTTP transactions on its head, as Spring does:
/// the caller gets the trace or Spring's error, and an accepted transaction is relayed to
/// peers once. `compute_transaction` neither queues nor relays, and `get_required_keys`
/// answers. A second node applies the same blocks without any transaction: both end with
/// the same head state, so nothing a transaction wrote reached block application.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_http_transactions_run_on_head_and_relay_once() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let node = chain.start_node(&tmp.path().join("busy"), |_| {}).await?;
    let quiet = chain.start_node(&tmp.path().join("quiet"), |_| {}).await?;
    chain.advance(&[&node, &quiet], 4).await?;
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let (mut peer, _) = connect_peer(node.p2p_local_addr().unwrap(), chain.chain_id(), 0x91).await;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();
    let short = Duration::from_millis(300);

    let first = chain.trx(&["dave"])?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&first)?).await?;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["transaction_id"], trx_id(&first)?, "{body}");
    let trace = &body["processed"];
    assert_eq!(trace["receipt"]["status"], "executed", "{body}");
    assert_eq!(
        trace["block_num"],
        chain.parent.block_num() + 1,
        "runs in the pending block: {body}"
    );
    assert_eq!(trace["action_traces"][0]["act"]["name"], "newaccount");
    assert_eq!(node.mempool_len().await?, 1);
    assert_eq!(
        next_relayed_trx(&mut peer, FAKE_IO).await,
        Some(first.to_fc_bytes()?.len()),
        "an accepted transaction is relayed"
    );

    // A duplicate, a transaction nobody authorized and an expired one get Spring's errors.
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&first)?).await?;
    assert_eq!((status, error_code(&body)), (409, 3_040_008), "{body}");
    let unauthorized = chain.unauthorized_trx(&["erin"])?;
    let (status, body) = post_chain_api(
        &client,
        &base,
        "push_transaction",
        packed_json(&unauthorized)?,
    )
    .await?;
    assert_eq!((status, error_code(&body)), (500, 3_090_003), "{body}");
    let expired = chain.expired_trx(&["frank"])?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&expired)?).await?;
    assert_eq!((status, error_code(&body)), (500, 3_040_005), "{body}");

    // `compute_transaction` returns the trace of a transaction it neither queues nor relays.
    let dry = chain.trx(&["grace"])?;
    let (status, body) = post_chain_api(
        &client,
        &base,
        "compute_transaction",
        serde_json::json!({ "transaction": packed_json(&dry)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["transaction_id"], trx_id(&dry)?, "{body}");
    assert_eq!(node.mempool_len().await?, 1, "only the first is queued");

    let genesis_key = crate::http_api::format_wire_public_key(&chain.key.public_key())
        .map_err(|e| anyhow!("{e:?}"))?;
    let (status, body) = post_chain_api(
        &client,
        &base,
        "get_required_keys",
        serde_json::json!({
            "transaction": {
                "expiration": "2025-01-01T00:10:00",
                "ref_block_num": 0,
                "ref_block_prefix": 0,
                "actions": [{
                    "account": "eosio",
                    "name": "newaccount",
                    "authorization": [{ "actor": "eosio", "permission": "active" }],
                    "data": ""
                }]
            },
            "available_keys": [genesis_key]
        }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["required_keys"],
        serde_json::json!([genesis_key]),
        "{body}"
    );

    // The next transaction the peer receives is the second accepted one: nothing above
    // was relayed, and the first was relayed once.
    let second = chain.trx(&["heidi", "ivan"])?;
    let (status, body) =
        post_chain_api(&client, &base, "push_transaction", packed_json(&second)?).await?;
    assert_eq!(status, 202, "{body}");
    assert_eq!(
        next_relayed_trx(&mut peer, FAKE_IO).await,
        Some(second.to_fc_bytes()?.len())
    );
    assert_eq!(next_relayed_trx(&mut peer, short).await, None);
    assert_eq!(node.mempool_len().await?, 2);

    // Blocks keep applying on the state their parent left, on both nodes alike.
    chain.advance(&[&node, &quiet], 3).await?;
    assert_eq!(
        node.head_state().await?.block_id,
        quiet.head_state().await?.block_id
    );
    assert_eq!(
        head_state_digest(&node, tmp.path().join("busy.bin")).await?,
        head_state_digest(&quiet, tmp.path().join("quiet.bin")).await?,
        "transactions pending on one node changed how its blocks applied"
    );
    let (status, body) = post_chain_api(
        &client,
        &base,
        "get_account",
        serde_json::json!({ "account_name": "dave" }),
    )
    .await?;
    assert_ne!(status, 200, "the account exists only in a block: {body}");

    drop(peer);
    for node in [node, quiet] {
        node.shutdown();
        node.wait_stopped().await?;
    }
    Ok(())
}

/// A transaction gossiped by a peer before the Savanna switch is run on the head and
/// relayed to the other peers when it is newly accepted. A duplicate, a transaction nobody
/// authorized and an expired one are not relayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_p2p_transactions_run_on_head_and_relay_onward() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let node = chain.start_node(tmp.path(), |_| {}).await?;
    chain.advance(&[&node], 4).await?;
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let addr = node.p2p_local_addr().unwrap();
    let (mut sender, _) = connect_peer(addr, chain.chain_id(), 0x91).await;
    let (mut listener, _) = connect_peer(addr, chain.chain_id(), 0x92).await;
    let short = Duration::from_millis(300);

    let first = chain.trx(&["dave"])?;
    write_payload(&mut sender, &trx_frame(&first)?).await?;
    assert_eq!(
        next_relayed_trx(&mut listener, FAKE_IO).await,
        Some(first.to_fc_bytes()?.len()),
        "a newly accepted transaction is relayed onward"
    );
    assert_eq!(node.mempool_len().await?, 1);

    for refused in [
        first.clone(),
        chain.unauthorized_trx(&["erin"])?,
        chain.expired_trx(&["frank"])?,
    ] {
        write_payload(&mut sender, &trx_frame(&refused)?).await?;
    }
    let second = chain.trx(&["heidi", "ivan"])?;
    write_payload(&mut sender, &trx_frame(&second)?).await?;
    assert_eq!(
        next_relayed_trx(&mut listener, FAKE_IO).await,
        Some(second.to_fc_bytes()?.len()),
        "the next relayed transaction is the next accepted one"
    );
    assert_eq!(next_relayed_trx(&mut listener, short).await, None);
    assert_eq!(
        next_relayed_trx(&mut sender, short).await,
        None,
        "a transaction is not sent back to the peer it came from"
    );
    assert_eq!(node.mempool_len().await?, 2);

    drop((sender, listener));
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// The per-host budget for gossiped transactions that fail applies before the Savanna
/// switch as after it: the first failure uses the budget up and the host's further
/// transactions are dropped without being executed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_p2p_failing_transactions_use_up_their_host_budget() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let node = chain
        .start_node(tmp.path(), |cfg| {
            cfg.p2p_inbound_admission = crate::p2p_admission::InboundAdmissionConfig {
                // The test peer is on loopback, which is exempt by default.
                limit_loopback: true,
                failed_trx_burst: Duration::from_micros(1),
                // The slowest refill, so that nothing returns during the test.
                failed_trx_refill_per_sec: Duration::from_micros(1),
                ..Default::default()
            };
        })
        .await?;
    chain.advance(&[&node], 4).await?;
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let (mut peer, _) = connect_peer(node.p2p_local_addr().unwrap(), chain.chain_id(), 0x91).await;

    const SENT: u64 = 6;
    for name in ["erin", "frank", "grace", "heidi", "ivan", "judy"] {
        write_payload(&mut peer, &trx_frame(&chain.unauthorized_trx(&[name])?)?).await?;
    }
    let registry = node.peer_registry();
    let dropped = tokio::time::timeout(FAKE_IO, async {
        loop {
            let dropped = registry.stats().inbound_trx_dropped_failure_budget;
            if dropped >= SENT - 1 {
                return dropped;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .context("failing transactions were not charged to their host")?;
    assert_eq!(
        dropped,
        SENT - 1,
        "the first is executed and fails, the rest are dropped"
    );
    assert_eq!(node.mempool_len().await?, 0);

    drop(peer);
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// The pool follows the selected branch as the Savanna writer's does: a transaction leaves
/// it when a block includes it and stays a known duplicate, and it returns to the pool when
/// a fork switch drops that block.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_pool_follows_included_and_dropped_blocks() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let node = chain.start_node(tmp.path(), |_| {}).await?;
    chain.advance(&[&node], 4).await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();

    let trx = chain.trx(&["dave"])?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&trx)?).await?;
    assert_eq!(status, 202, "{body}");
    assert_eq!(node.mempool_len().await?, 1);
    let receipt = &body["processed"]["receipt"];
    let header = antelope_primitives::TransactionReceiptHeader {
        status: antelope_primitives::TransactionStatus::Executed,
        cpu_usage_us: u32::try_from(receipt["cpu_usage_us"].as_u64().context("cpu")?)?,
        net_usage_words: antelope_primitives::VarUint32(u32::try_from(
            receipt["net_usage_words"].as_u64().context("net")?,
        )?),
    };

    // Two blocks on the same parent: one with the transaction, and a later empty one.
    let mut fork = OwnChain {
        key: antelope_crypto::PrivateKey::from_k1_bytes([7; 32])?,
        spec: chain.spec.clone(),
        genesis_json: chain.genesis_json.clone(),
        parent: chain.parent.clone(),
        history: chain.history.clone(),
        pending_schedule_hash: chain.pending_schedule_hash,
        user_actions: chain.user_actions,
    };
    let with_trx = chain.block_with(1, &[(&trx, header)])?;
    node.apply_raw_block(with_trx.to_fc_bytes()?).await?;
    assert_eq!(node.head_state().await?.block_id, with_trx.block_id()?);
    assert_eq!(node.mempool_len().await?, 0, "the block included it");
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&trx)?).await?;
    assert_eq!(
        (status, error_code(&body)),
        (409, 3_040_008),
        "an included transaction stays a duplicate: {body}"
    );

    // The other branch grows longer: the block with the transaction is dropped.
    let side = fork.block_with(2, &[])?;
    node.apply_raw_block(side.to_fc_bytes()?).await?;
    let tip = fork.block()?;
    node.apply_raw_block(tip.to_fc_bytes()?).await?;
    assert_eq!(node.head_state().await?.block_id, tip.block_id()?);
    assert_eq!(
        node.mempool_len().await?,
        1,
        "the transaction of the dropped block is pending again"
    );

    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// A transaction the chain refuses gets the same Spring error on both sides of the Savanna
/// switch: the legacy loop and the Savanna writer answer through the same path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_transaction_errors_match_across_the_savanna_switch() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (mut cfg, blocks) = alcor_genesis_fixture(tmp.path(), ReplayBackendKind::Mdbx)?;
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    let (chain_id, timing) = (cfg.chain_id, cfg.spec.timing);
    let node = NodeRuntime::start_with_producer_and_storage(
        cfg,
        ProducerNodeConfig::default(),
        NodeStorageConfig::default(),
    )
    .await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();
    // Nobody holds this chain's keys here: the transaction is well formed and unauthorized.
    let stranger = antelope_crypto::PrivateKey::from_k1_bytes([9; 32])?;
    let unauthorized = |head: &SignedBlock| {
        newaccount_trx(
            chain_id,
            &timing,
            &head.signed_header.header,
            &stranger,
            &stranger,
            &["dave"],
            30,
        )
    };

    for block in &blocks[1..60] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let (status, before) = post_chain_api(
        &client,
        &base,
        "send_transaction",
        packed_json(&unauthorized(&blocks[59])?)?,
    )
    .await?;
    assert_eq!((status, error_code(&before)), (500, 3_090_003), "{before}");

    for block in &blocks[60..] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(
        node.writer.savanna_head().is_some(),
        "crossed the Savanna switch"
    );
    let (status, after) = post_chain_api(
        &client,
        &base,
        "send_transaction",
        packed_json(&unauthorized(blocks.last().unwrap())?)?,
    )
    .await?;
    assert_eq!((status, error_code(&after)), (500, 3_090_003), "{after}");
    assert_eq!(before["error"]["name"], after["error"]["name"]);

    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// The transactions the block at `blocks[index]` carries.
fn block_trxs(blocks: &[SignedBlock], index: usize) -> Vec<PackedTransaction> {
    blocks[index]
        .transactions
        .iter()
        .filter_map(|receipt| match &receipt.trx {
            antelope_primitives::TransactionReceiptTrx::Packed(packed) => Some((**packed).clone()),
            antelope_primitives::TransactionReceiptTrx::Id(_) => None,
        })
        .collect()
}

/// Waits until the node has dropped `count` gossiped transactions because the host that
/// sent them had used up its budget for transactions that fail.
async fn dropped_for_host_budget(node: &NodeRuntimeHandle, count: u64) -> Result<()> {
    let registry = node.peer_registry();
    tokio::time::timeout(FAKE_IO, async {
        while registry.stats().inbound_trx_dropped_failure_budget < count {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| {
        format!(
            "{} transactions dropped for the host's budget, expected {count}",
            registry.stats().inbound_trx_dropped_failure_budget
        )
    })?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        registry.stats().inbound_trx_dropped_failure_budget,
        count,
        "no further transaction is dropped"
    );
    Ok(())
}

/// A node on the recorded chain that crosses the Savanna switch, with the chain API and a
/// budget for failing transactions that a host uses up with its first one.
async fn start_recorded_chain(
    root: &Path,
) -> Result<(NodeRuntimeHandle, Vec<SignedBlock>, Checksum256, TimingSpec)> {
    let (mut cfg, blocks) = alcor_genesis_fixture(root, ReplayBackendKind::Mdbx)?;
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    cfg.p2p_inbound_admission = crate::p2p_admission::InboundAdmissionConfig {
        // The test peer is on loopback, which is exempt by default.
        limit_loopback: true,
        failed_trx_burst: Duration::from_micros(1),
        // The slowest refill, so that nothing returns during the test.
        failed_trx_refill_per_sec: Duration::from_micros(1),
        ..Default::default()
    };
    let (chain_id, timing) = (cfg.chain_id, cfg.spec.timing);
    let node = NodeRuntime::start_with_producer_and_storage(
        cfg,
        ProducerNodeConfig::default(),
        NodeStorageConfig::default(),
    )
    .await?;
    Ok((node, blocks, chain_id, timing))
}

/// A transaction creating `name` that nobody authorized, valid at `head`. Nobody holds the
/// keys of the recorded chain here.
fn unauthorized_at(
    chain_id: Checksum256,
    timing: &TimingSpec,
    head: &SignedBlock,
    name: &str,
) -> Result<PackedTransaction> {
    let stranger = antelope_crypto::PrivateKey::from_k1_bytes([9; 32])?;
    newaccount_trx(
        chain_id,
        timing,
        &head.signed_header.header,
        &stranger,
        &stranger,
        &[name],
        30,
    )
}

/// The transaction pool crosses the Savanna switch with the state. A transaction the legacy
/// loop accepted, and then saw in a block, is one the Savanna writer's pool knows: a peer
/// that gossips it again gets it dropped as a duplicate without it being run, which costs
/// the peer's host nothing. Had the pool not crossed the switch, the transaction would be
/// run, fail as a duplicate on the chain and use up the host's budget.
///
/// Nobody holds the keys of the one chain here that reaches the switch, and each of its
/// recorded transactions is in a block before the switch, so none can still be pending at
/// it: the pool is seen to cross by what it remembers as included.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_pool_crosses_the_savanna_switch() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (node, blocks, chain_id, timing) = start_recorded_chain(tmp.path()).await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();

    // Block #79 of the recorded chain carries transactions that are valid on #78.
    const CARRIER: usize = 78;
    assert_eq!(blocks[CARRIER].block_num(), 79);
    for block in &blocks[1..CARRIER] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    let recorded = block_trxs(&blocks, CARRIER);
    let known = recorded.first().context("recorded transaction")?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(known)?).await?;
    assert_eq!(status, 202, "{body}");
    assert_eq!(node.mempool_len().await?, 1);
    node.apply_raw_block(blocks[CARRIER].to_fc_bytes()?).await?;
    assert_eq!(node.mempool_len().await?, 0, "the block included it");
    let (status, before) =
        post_chain_api(&client, &base, "send_transaction", packed_json(known)?).await?;
    assert_eq!((status, error_code(&before)), (409, 3_040_008), "{before}");
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");

    for block in &blocks[CARRIER + 1..] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(
        node.writer.savanna_head().is_some(),
        "crossed the Savanna switch"
    );
    assert_eq!(node.mempool_len().await?, 0);
    let (status, after) =
        post_chain_api(&client, &base, "send_transaction", packed_json(known)?).await?;
    assert_eq!((status, error_code(&after)), (409, 3_040_008), "{after}");
    assert_eq!(before, after, "the same answer on both sides of the switch");

    // Gossiped twice, the known transaction costs the host nothing: its first failing
    // transaction is still run, and only the one after that is dropped.
    let (mut peer, _) = connect_peer(node.p2p_local_addr().unwrap(), chain_id, 0x91).await;
    for _ in 0..2 {
        write_payload(&mut peer, &trx_frame(known)?).await?;
    }
    for name in ["erin", "frank"] {
        let failing = unauthorized_at(chain_id, &timing, blocks.last().unwrap(), name)?;
        write_payload(&mut peer, &trx_frame(&failing)?).await?;
    }
    dropped_for_host_budget(&node, 1).await?;

    drop(peer);
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

fn push_wasm_section(id: u8, body: &[u8], out: &mut Vec<u8>) {
    assert!(body.len() < 0x80, "one-byte LEB128 length");
    out.push(id);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
}

fn push_sleb128_i64(mut value: i64, out: &mut Vec<u8>) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

/// Minimal privileged contract for `eosio`: on action `preact`, passes its 32-byte action data
/// to `env.preactivate_feature`; every other action (including `onblock`) is a no-op.
fn preactivate_wasm() -> Result<Vec<u8>> {
    const I32: u8 = 0x7f;
    const I64: u8 = 0x7e;
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    // Types: 0 = apply, 1 = read_action_data(i32, i32) -> i32, 2 = preactivate_feature(i32).
    push_wasm_section(
        1,
        &[
            3, 0x60, 3, I64, I64, I64, 0, 0x60, 2, I32, I32, 1, I32, 0x60, 1, I32, 0,
        ],
        &mut module,
    );
    let mut imports = vec![2];
    for (name, ty) in [("read_action_data", 1u8), ("preactivate_feature", 2u8)] {
        imports.push(3);
        imports.extend_from_slice(b"env");
        imports.push(name.len() as u8);
        imports.extend_from_slice(name.as_bytes());
        imports.extend_from_slice(&[0, ty]);
    }
    push_wasm_section(2, &imports, &mut module);
    push_wasm_section(3, &[1, 0], &mut module); // func 2 = apply, type 0
    push_wasm_section(5, &[1, 0, 1], &mut module); // 1 page of memory
    let mut exports = vec![2, 6];
    exports.extend_from_slice(b"memory");
    exports.extend_from_slice(&[2, 0, 5]);
    exports.extend_from_slice(b"apply");
    exports.extend_from_slice(&[0, 2]);
    push_wasm_section(7, &exports, &mut module);

    let mut body = vec![0, 0x20, 2, 0x42]; // 0 locals; local.get 2; i64.const `preact`
    push_sleb128_i64(Name::from_str("preact")?.as_u64() as i64, &mut body);
    body.extend_from_slice(&[
        0x51, // i64.eq
        0x04, 0x40, // if
        0x41, 16, 0x41, 32, // ptr = 16 (non-null), len = 32
        0x10, 0,    // call read_action_data
        0x1a, // drop
        0x41, 16, // ptr = 16
        0x10, 1, // call preactivate_feature
        0x0b, 0x0b, // end if, end func
    ]);
    let mut code = vec![1, body.len() as u8];
    code.extend_from_slice(&body);
    push_wasm_section(10, &code, &mut module);
    Ok(module)
}

/// Minimal privileged contract for `eosio`: on action `setfin`, passes its packed finalizer
/// policy payload to `env.set_finalizers(0, ptr, len)`; every other action is a no-op.
fn set_finalizers_wasm() -> Result<Vec<u8>> {
    const I32: u8 = 0x7f;
    const I64: u8 = 0x7e;
    let mut module = b"\0asm\x01\0\0\0".to_vec();
    // Types: 0 = apply, 1 = action_data_size() -> i32,
    //        2 = read_action_data(i32, i32) -> i32, 3 = set_finalizers(i64, i32, i32).
    push_wasm_section(
        1,
        &[
            4, 0x60, 3, I64, I64, I64, 0, 0x60, 0, 1, I32, 0x60, 2, I32, I32, 1, I32, 0x60, 3, I64,
            I32, I32, 0,
        ],
        &mut module,
    );
    let mut imports = vec![3];
    for (name, ty) in [
        ("action_data_size", 1u8),
        ("read_action_data", 2u8),
        ("set_finalizers", 3u8),
    ] {
        imports.push(3);
        imports.extend_from_slice(b"env");
        imports.push(name.len() as u8);
        imports.extend_from_slice(name.as_bytes());
        imports.extend_from_slice(&[0, ty]);
    }
    push_wasm_section(2, &imports, &mut module);
    push_wasm_section(3, &[1, 0], &mut module); // func 3 = apply, type 0
    push_wasm_section(5, &[1, 0, 1], &mut module); // 1 page of memory
    let mut exports = vec![2, 6];
    exports.extend_from_slice(b"memory");
    exports.extend_from_slice(&[2, 0, 5]);
    exports.extend_from_slice(b"apply");
    exports.extend_from_slice(&[0, 3]);
    push_wasm_section(7, &exports, &mut module);

    let mut body = vec![1, 1, I32, 0x20, 2, 0x42]; // 1 i32 local (#3); local.get 2; i64.const `setfin`
    push_sleb128_i64(Name::from_str("setfin")?.as_u64() as i64, &mut body);
    body.extend_from_slice(&[
        0x51, // i64.eq
        0x04, 0x40, // if
        0x10, 0, // call action_data_size
        0x21, 3, // local.set 3 (len)
        0x41, 16, 0x20, 3, // ptr = 16, len
        0x10, 1,    // call read_action_data
        0x1a, // drop
        0x42, 0, 0x41, 16, 0x20, 3, // format = 0, ptr = 16, len
        0x10, 2, // call set_finalizers
        0x0b, 0x0b, // end if, end func
    ]);
    let mut code = vec![1, body.len() as u8];
    code.extend_from_slice(&body);
    push_wasm_section(10, &code, &mut module);
    Ok(module)
}

/// A self-signed legacy DPoS chain whose keys the test holds, capable of activating `SAVANNA`,
/// running `set_finalizers` in IF genesis, crossing the critical block, and producing proper
/// Savanna blocks afterwards.
struct SavannaSwitchChain {
    key: antelope_crypto::PrivateKey,
    spec: ChainSpec,
    genesis_json: String,
    parent: BlockHeader,
    history: Vec<Checksum256>,
    pending_schedule_hash: Checksum256,
    next_sequence: u64,
    eosio_code_sequence: u32,
    action_return_value: bool,
    no_dup_deferred_id: bool,
    state: ChainState<antelope_state::MemBackend>,
    replay: Option<LegacyReplayState>,
    executor: LegacyBlockExecutor,
    savanna: Option<SavannaChainController<antelope_state::MemBackend>>,
}

impl SavannaSwitchChain {
    fn new() -> Result<Self> {
        let base = OwnChain::new()?;
        let genesis = resolve_legacy_spring_genesis(&base.genesis_json, &base.spec, None)?;
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        seed_legacy_genesis_chain_state(&mut state, &base.spec, &genesis)?;
        let replay = LegacyReplayState::from_genesis(
            base.spec.clone(),
            genesis.header.timestamp,
            genesis.spring_genesis.initial_key,
        )?;
        let executor =
            LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)?;
        Ok(Self {
            key: base.key,
            spec: base.spec,
            genesis_json: base.genesis_json,
            parent: base.parent,
            history: base.history,
            pending_schedule_hash: base.pending_schedule_hash,
            next_sequence: 1,
            eosio_code_sequence: 0,
            action_return_value: false,
            no_dup_deferred_id: false,
            state,
            replay: Some(replay),
            executor,
            savanna: None,
        })
    }

    fn chain_id(&self) -> Checksum256 {
        self.spec.network.chain_id
    }

    async fn start_node(
        &self,
        root: &Path,
        customize_producer: impl FnOnce(&mut ProducerNodeConfig),
    ) -> Result<NodeRuntimeHandle> {
        fs::create_dir_all(root)?;
        let genesis_json = root.join("genesis.json");
        fs::write(&genesis_json, &self.genesis_json)?;
        let mut cfg = test_config(root.join("node"), ReplayBackendKind::Mdbx);
        cfg.spec = self.spec.clone();
        cfg.chain_id = self.chain_id();
        cfg.snapshot = None;
        cfg.genesis_json = Some(genesis_json);
        cfg.p2p_listen = Some("127.0.0.1:0".parse()?);
        cfg.http_listen = Some("127.0.0.1:0".parse()?);
        let mut producer = ProducerNodeConfig::default();
        customize_producer(&mut producer);
        NodeRuntime::start_with_producer_and_storage(cfg, producer, NodeStorageConfig::default())
            .await
    }

    fn signed_actions(
        &self,
        actions: Vec<antelope_primitives::Action>,
    ) -> Result<PackedTransaction> {
        signed_trx(
            self.chain_id(),
            &self.spec.timing,
            &self.parent,
            &self.key,
            actions,
            30,
        )
    }

    fn trx(&self, names: &[&str]) -> Result<PackedTransaction> {
        newaccount_trx(
            self.chain_id(),
            &self.spec.timing,
            &self.parent,
            &self.key,
            &self.key,
            names,
            30,
        )
    }

    fn speculate_receipt(
        &mut self,
        packed: &PackedTransaction,
    ) -> Result<antelope_primitives::TransactionReceiptHeader> {
        let mut policy = antelope_chain::SpeculativeTrxPolicy::default();
        let replay = self.replay.as_ref().context("already in Savanna")?;
        let trace = replay.push_transaction_speculative(
            &mut self.state,
            &mut self.executor,
            &mut policy,
            packed,
            None,
            &antelope_chain::SpeculativeTrxOptions::default(),
        )?;
        trace.receipt.context("speculative trace missing receipt")
    }

    fn next_legacy_block(
        &mut self,
        header_extensions: Vec<antelope_primitives::HeaderExtension>,
        trxs: &[PackedTransaction],
    ) -> Result<SignedBlock> {
        use antelope_crypto::{LegacyMerkle, MerkleTree, sha256_pair};
        use antelope_primitives::HeaderExtension;

        let eosio = antelope_chain::EOSIO_ACCOUNT;
        let setcode_name = Name::from_str("setcode")?;
        let next_slot = BlockSlot::new(self.parent.timestamp.as_u32() + 1);
        let pending_block_time_us = self.spec.timing.slot_to_timestamp_us(next_slot)?;

        for ext in &header_extensions {
            if let HeaderExtension::ProtocolFeatureActivation(pfa) = ext {
                if pfa
                    .protocol_features
                    .contains(&antelope_chain::ProtocolFeature::ActionReturnValue.default_digest())
                {
                    self.action_return_value = true;
                }
                if pfa.protocol_features.contains(
                    &antelope_chain::ProtocolFeature::NoDuplicateDeferredId.default_digest(),
                ) {
                    self.no_dup_deferred_id = true;
                }
            }
        }

        let mut receipts_with_trx = Vec::with_capacity(trxs.len());
        for packed in trxs {
            let header = self.speculate_receipt(packed)?;
            receipts_with_trx.push((packed, header));
        }

        let previous = self.parent.block_id()?;
        let onblock = antelope_chain::build_onblock_transaction(
            &self.parent,
            self.no_dup_deferred_id,
            pending_block_time_us,
            &previous,
        )?;
        let user_actions = trxs
            .iter()
            .map(|packed| Ok(packed.unpack_transaction()?.actions))
            .collect::<Result<Vec<_>>>()?;

        let mut receipt_digests = Vec::new();
        for action in onblock.actions.iter().chain(user_actions.iter().flatten()) {
            if action.account == eosio && action.name == setcode_name {
                self.eosio_code_sequence += 1;
            }
            let seq = self.next_sequence;
            self.next_sequence += 1;
            let act_digest = if self.action_return_value {
                action.digest(&[])?
            } else {
                action.digest_legacy()?
            };
            receipt_digests.push(
                antelope_primitives::ActionReceipt {
                    receiver: eosio,
                    act_digest,
                    global_sequence: seq,
                    recv_sequence: seq,
                    auth_sequence: [(eosio, seq)].into(),
                    code_sequence: antelope_primitives::VarUint32(self.eosio_code_sequence),
                    abi_sequence: antelope_primitives::VarUint32(0),
                }
                .digest_legacy()?,
            );
        }

        let transactions = receipts_with_trx
            .into_iter()
            .map(|(packed, header)| antelope_primitives::TransactionReceipt {
                header,
                trx: antelope_primitives::TransactionReceiptTrx::Packed(Box::new(packed.clone())),
            })
            .collect();
        let raw_extensions = header_extensions
            .iter()
            .map(HeaderExtension::to_extension)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut block = SignedBlock {
            signed_header: antelope_primitives::SignedBlockHeader {
                header: BlockHeader {
                    timestamp: next_slot,
                    producer: eosio,
                    previous,
                    confirmed: 0,
                    action_mroot: LegacyMerkle.root(&receipt_digests),
                    header_extensions: raw_extensions,
                    ..Default::default()
                },
                producer_signature: WireSignature::K1([0; 65]),
            },
            transactions,
            block_extensions: Vec::new(),
        };
        block.signed_header.header.transaction_mroot = block.compute_transaction_mroot()?;
        let header = &block.signed_header.header;
        let digest = sha256_pair(
            &sha256_pair(&header.digest()?, &LegacyMerkle.root(&self.history)),
            &self.pending_schedule_hash,
        );
        block.signed_header.producer_signature = self.key.sign_digest(&digest)?;

        let replay = self.replay.take().context("already in Savanna")?;
        let next_replay = replay.apply_block(&mut self.state, &mut self.executor, &block)?;
        if next_replay.is_ready_for_savanna() {
            let handoff = next_replay.into_savanna()?;
            let state = std::mem::replace(
                &mut self.state,
                ChainState::new_in_memory(ReversibleLimits::default()),
            );
            self.savanna = Some(SavannaChainController::from_legacy_transition(
                state,
                handoff,
                ExecutionTier::Wasmi,
            )?);
        } else {
            self.replay = Some(next_replay);
        }
        self.history.push(header.block_id()?);
        self.parent = header.clone();
        Ok(block)
    }

    fn setcode_trx(&self, wasm: Vec<u8>) -> Result<PackedTransaction> {
        let eosio = antelope_chain::EOSIO_ACCOUNT;
        let mut data = eosio.to_fc_bytes()?;
        data.extend([0, 0]); // vmtype, vmversion
        data.extend(antelope_primitives::VarUint32(wasm.len() as u32).to_fc_bytes()?);
        data.extend(wasm);
        self.signed_actions(vec![antelope_primitives::Action {
            account: eosio,
            name: Name::from_str("setcode")?,
            authorization: vec![antelope_primitives::PermissionLevel {
                actor: eosio,
                permission: Name::from_str("active")?,
            }],
            data,
        }])
    }

    /// Advances the chain up to the block immediately preceding IF genesis: `SAVANNA` is
    /// activated and `eosio` has the `set_finalizers` contract installed, while consensus is
    /// still legacy DPoS.
    async fn prepare_for_if_genesis(&mut self, node: &NodeRuntimeHandle) -> Result<()> {
        use antelope_chain::ProtocolFeature;
        use antelope_primitives::{HeaderExtension, ProtocolFeatureActivation};

        let eosio = antelope_chain::EOSIO_ACCOUNT;
        let active = Name::from_str("active")?;

        // Block #2: activate PREACTIVATE_FEATURE.
        let b2 = self.next_legacy_block(
            vec![HeaderExtension::ProtocolFeatureActivation(
                ProtocolFeatureActivation {
                    protocol_features: vec![ProtocolFeature::PreactivateFeature.default_digest()],
                },
            )],
            &[],
        )?;
        node.apply_raw_block(b2.to_fc_bytes()?).await?;

        // Block #3: install the minimal `preact` helper contract on `eosio`.
        let set_preact = self.setcode_trx(preactivate_wasm()?)?;
        let b3 = self.next_legacy_block(Vec::new(), &[set_preact])?;
        node.apply_raw_block(b3.to_fc_bytes()?).await?;

        // Block #4: preactivate all 21 SAVANNA dependencies and SAVANNA itself.
        let remaining_features: Vec<Checksum256> = ProtocolFeature::ALL[1..]
            .iter()
            .map(|f| f.default_digest())
            .collect();
        let preact_actions = remaining_features
            .iter()
            .map(|digest| antelope_primitives::Action {
                account: eosio,
                name: Name::from_str("preact").unwrap(),
                authorization: vec![antelope_primitives::PermissionLevel {
                    actor: eosio,
                    permission: active,
                }],
                data: digest.as_bytes().to_vec(),
            })
            .collect();
        let preact_trx = self.signed_actions(preact_actions)?;
        let b4 = self.next_legacy_block(Vec::new(), &[preact_trx])?;
        node.apply_raw_block(b4.to_fc_bytes()?).await?;

        // Block #5: activate all preactivated protocol features including SAVANNA.
        let b5 = self.next_legacy_block(
            vec![HeaderExtension::ProtocolFeatureActivation(
                ProtocolFeatureActivation {
                    protocol_features: remaining_features,
                },
            )],
            &[],
        )?;
        node.apply_raw_block(b5.to_fc_bytes()?).await?;

        // Block #6: install the minimal `setfin` helper contract on `eosio`.
        let set_fin_code = self.setcode_trx(set_finalizers_wasm()?)?;
        let b6 = self.next_legacy_block(Vec::new(), &[set_fin_code])?;
        node.apply_raw_block(b6.to_fc_bytes()?).await?;
        Ok(())
    }

    /// Applies IF genesis (running `set_finalizers`) and the critical block so the node hands
    /// off from the legacy writer to the Savanna writer. Returns the IF genesis block number.
    async fn cross_savanna_switch(&mut self, node: &NodeRuntimeHandle) -> Result<u32> {
        use antelope_crypto::{bls_public_key_from_secret, bls_secret_key_from_seed};
        use antelope_finality::{FinalizerAuthority, FinalizerPolicy};
        use antelope_primitives::{
            FcEncode, FcWriter, FinalityExtension, HeaderExtension, QcClaim, VarUint32,
        };

        let eosio = antelope_chain::EOSIO_ACCOUNT;
        let sk = bls_secret_key_from_seed(&[0x42u8; 32])?;
        let pk = bls_public_key_from_secret(&sk)?;
        let policy = FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: vec![FinalizerAuthority {
                description: "fin1".to_owned(),
                weight: 1,
                public_key: pk,
            }],
        };
        let diff = FinalizerPolicy::default().create_diff(&policy)?;

        let mut w = FcWriter::new();
        policy.threshold.fc_encode(&mut w)?;
        VarUint32(policy.finalizers.len() as u32).fc_encode(&mut w)?;
        for fin in &policy.finalizers {
            fin.description.fc_encode(&mut w)?;
            fin.weight.fc_encode(&mut w)?;
            fin.public_key.0.to_vec().fc_encode(&mut w)?;
        }
        let setfin_trx = self.signed_actions(vec![antelope_primitives::Action {
            account: eosio,
            name: Name::from_str("setfin")?,
            authorization: vec![antelope_primitives::PermissionLevel {
                actor: eosio,
                permission: Name::from_str("active")?,
            }],
            data: w.into_bytes(),
        }])?;

        let if_genesis_num = self.parent.block_num() + 1;
        let if_genesis = self.next_legacy_block(
            vec![HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: if_genesis_num,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: Some(diff),
                new_proposer_policy_diff: None,
            })],
            &[setfin_trx],
        )?;
        node.apply_raw_block(if_genesis.to_fc_bytes()?).await?;
        assert!(
            node.writer.savanna_head().is_none(),
            "IF genesis alone is not yet DPoS irreversible"
        );

        let critical = self.next_legacy_block(
            vec![HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: if_genesis_num,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })],
            &[],
        )?;
        node.apply_raw_block(critical.to_fc_bytes()?).await?;
        Ok(if_genesis_num)
    }

    /// Produces and returns the next proper Savanna block carrying `candidate_transactions`.
    fn produce_savanna_block(
        &mut self,
        candidate_transactions: Vec<PackedTransaction>,
    ) -> Result<SignedBlock> {
        let ctrl = self
            .savanna
            .as_mut()
            .context("chain has not crossed into Savanna")?;
        let mut signer = LocalKeyStore::new();
        signer.insert_block_key(antelope_crypto::PrivateKey::from_k1_bytes([7; 32])?);
        let next_slot = BlockSlot::new(self.parent.timestamp.as_u32() + 1);
        let produced = ctrl.produce_block(
            ProduceBlockRequest {
                slot: next_slot,
                expected_producer: Some(antelope_chain::EOSIO_ACCOUNT),
                qc: None,
                qc_proof: None,
                candidate_transactions,
                additional_protocol_feature_activations: Vec::new(),
                max_block_cpu_budget_us: None,
                max_transaction_time_us: None,
                production_deadline: None,
            },
            &signer,
            None,
        )?;
        self.parent = produced.signed_block.signed_header.header.clone();
        Ok(produced.signed_block)
    }
}

async fn query_subjective_billing(
    node: &NodeRuntimeHandle,
    account: Name,
) -> Result<antelope_chain::SubjectiveBillingSnapshot> {
    let (reply, rx) = std_mpsc::sync_channel(1);
    node.writer
        .send_cmd_async(WriterCommand::ProducerGetSubjectiveBillingSync {
            account: Some(account),
            reply,
        })
        .await?;
    tokio::task::spawn_blocking(move || {
        rx.recv()
            .map_err(|_| anyhow!("chain writer dropped ProducerGetSubjectiveBillingSync reply"))
    })
    .await?
}

/// On a self-signed chain that crosses the Savanna switch, both a still-pending mempool
/// transaction and an account's subjective billing ledger survive the legacy-to-Savanna
/// handoff: after the critical block, the pending transaction remains in the Savanna mempool
/// (and is settled when a proper Savanna block includes it), while the account's pre-switch
/// pending CPU bill, failure charge, and failure-throttle state remain intact and enforced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_pending_transaction_and_subjective_billing_cross_the_savanna_switch() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let mut chain = SavannaSwitchChain::new()?;
    let node = chain
        .start_node(tmp.path(), |producer| {
            producer.subjective_billing.disable_subjective_api_billing = false;
            producer.subjective_billing.subjective_account_max_failures = 1;
            producer
                .subjective_billing
                .subjective_account_max_failures_window_size = 10;
        })
        .await?;
    chain.prepare_for_if_genesis(&node).await?;
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");

    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();
    let eosio = antelope_chain::EOSIO_ACCOUNT;

    // 1. Before the switch, push a valid signed transaction that stays pending across the
    //    transition, charging `eosio`'s pending subjective CPU ledger.
    let pending = chain.trx(&["dave"])?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&pending)?).await?;
    assert_eq!(status, 202, "{body}");
    let pending_cpu_us = body["processed"]["receipt"]["cpu_usage_us"]
        .as_u64()
        .context("pending tx cpu_usage_us")?;
    assert!(pending_cpu_us > 0, "{body}");
    assert_eq!(node.mempool_len().await?, 1);

    // 2. Also before the switch, push a verified-authorization failing transaction (creating
    //    `erin` twice in one tx) so `eosio` accrues a subjective failure charge and hits
    //    `subjective_account_max_failures = 1`.
    let dup_erin = newaccount_actions(&chain.key, &["erin"])?;
    let failing = chain.signed_actions([dup_erin.clone(), dup_erin].concat())?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&failing)?).await?;
    assert_eq!(status, 500, "{body}");
    assert!(
        body.to_string().contains("account erin already exists"),
        "{body}"
    );
    assert_eq!(node.mempool_len().await?, 1);

    // Confirm failure throttling is already active before the switch.
    let blocked_before = chain.trx(&["frank"])?;
    let (status, body) = post_chain_api(
        &client,
        &base,
        "send_transaction",
        packed_json(&blocked_before)?,
    )
    .await?;
    assert_eq!(
        (status, error_code(&body)),
        (500, 3_080_004),
        "expected pre-switch subjective failure throttle: {body}"
    );
    assert!(
        body.to_string().contains("subjective_account_max_failures"),
        "{body}"
    );
    assert_eq!(node.mempool_len().await?, 1);

    // 3. Cross IF genesis and the critical block without including `pending`.
    chain.cross_savanna_switch(&node).await?;
    // Synchronize with the writer thread so the Savanna handoff finishes publishing `savanna_head`.
    let head_after_switch = node.head_state().await?;
    assert_eq!(head_after_switch.block_num, chain.parent.block_num());
    assert!(
        node.writer.savanna_head().is_some(),
        "crossed the Savanna switch"
    );

    // 4. Verify the still-pending transaction survived in the Savanna mempool.
    assert_eq!(
        node.mempool_len().await?,
        1,
        "still-pending transaction must survive into the Savanna mempool"
    );
    let (status, dup_after) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&pending)?).await?;
    assert_eq!(
        (status, error_code(&dup_after)),
        (409, 3_040_008),
        "re-pushing the pending transaction after handoff must return duplicate: {dup_after}"
    );

    // 5. Verify `eosio`'s subjective billing ledger (pending bill, failure bill, and throttle
    //    window) survived into `SavannaChainController` and is actively enforced.
    let sb_after_switch = query_subjective_billing(&node, eosio).await?;
    assert!(sb_after_switch.tracked_accounts >= 1, "{sb_after_switch:?}");
    assert_eq!(
        sb_after_switch.pending_transactions, 1,
        "{sb_after_switch:?}"
    );
    let acct_sb = sb_after_switch
        .account
        .as_ref()
        .context("missing eosio subjective billing status")?;
    assert_eq!(acct_sb.pending_cpu_us, pending_cpu_us, "{acct_sb:?}");
    assert!(acct_sb.decayed_failure_cpu_us > 0, "{acct_sb:?}");
    assert_eq!(acct_sb.failures_in_window, 1, "{acct_sb:?}");
    assert!(acct_sb.throttled, "{acct_sb:?}");
    assert_eq!(
        acct_sb.subjective_cpu_bill_us,
        acct_sb.pending_cpu_us + acct_sb.decayed_failure_cpu_us,
        "{acct_sb:?}"
    );

    let (status, acct_json) = post_chain_api(
        &client,
        &base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{acct_json}");
    assert_eq!(
        acct_json["subjective_cpu_bill_limit"]["used"].as_u64(),
        Some(acct_sb.subjective_cpu_bill_us),
        "get_account must reflect handed-off subjective CPU bill: {acct_json}"
    );

    let blocked_after = chain.trx(&["grace"])?;
    let (status, body) = post_chain_api(
        &client,
        &base,
        "send_transaction",
        packed_json(&blocked_after)?,
    )
    .await?;
    assert_eq!(
        (status, error_code(&body)),
        (500, 3_080_004),
        "handed-off subjective failure throttle must still apply in Savanna: {body}"
    );
    assert!(
        body.to_string().contains("subjective_account_max_failures"),
        "{body}"
    );

    // 6. Include the pre-switch pending transaction in a post-switch proper Savanna block and
    //    verify the Savanna writer settles both the mempool entry and its pending subjective bill
    //    while keeping the failure ledger intact.
    let proper = chain.produce_savanna_block(vec![pending.clone()])?;
    assert!(proper.is_proper_svnn_block());
    assert_eq!(proper.transactions.len(), 1);
    node.apply_raw_block(proper.to_fc_bytes()?).await?;

    assert_eq!(
        node.mempool_len().await?,
        0,
        "post-switch Savanna block must settle the pre-switch pending transaction"
    );
    let (status, dup_settled) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&pending)?).await?;
    assert_eq!(
        (status, error_code(&dup_settled)),
        (409, 3_040_008),
        "settled transaction must remain a known duplicate: {dup_settled}"
    );
    let (status, dave_json) = post_chain_api(
        &client,
        &base,
        "get_account",
        serde_json::json!({ "account_name": "dave" }),
    )
    .await?;
    assert_eq!(
        status, 200,
        "pre-switch pending transaction should create `dave` in Savanna: {dave_json}"
    );

    let sb_after_settle = query_subjective_billing(&node, eosio).await?;
    assert_eq!(
        sb_after_settle.pending_transactions, 0,
        "{sb_after_settle:?}"
    );
    let settled_acct_sb = sb_after_settle
        .account
        .as_ref()
        .context("missing eosio subjective billing status after settle")?;
    assert_eq!(settled_acct_sb.pending_cpu_us, 0, "{settled_acct_sb:?}");
    assert!(
        settled_acct_sb.decayed_failure_cpu_us > 0,
        "{settled_acct_sb:?}"
    );
    assert_eq!(settled_acct_sb.failures_in_window, 1, "{settled_acct_sb:?}");
    assert!(settled_acct_sb.throttled, "{settled_acct_sb:?}");

    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// A host that used up its budget for failing transactions before the Savanna switch has
/// it used up after: its next failing transaction is dropped without being run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_host_failure_budget_crosses_the_savanna_switch() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let (node, blocks, chain_id, timing) = start_recorded_chain(tmp.path()).await?;
    const BEFORE: usize = 60;
    for block in &blocks[1..BEFORE] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");

    // The first failing transaction of a host is run and uses its budget up: the second is
    // dropped without being run.
    let (mut peer, _) = connect_peer(node.p2p_local_addr().unwrap(), chain_id, 0x91).await;
    for name in ["erin", "frank"] {
        let failing = unauthorized_at(chain_id, &timing, &blocks[BEFORE - 1], name)?;
        write_payload(&mut peer, &trx_frame(&failing)?).await?;
    }
    dropped_for_host_budget(&node, 1).await?;
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    drop(peer);

    for block in &blocks[BEFORE..] {
        node.apply_raw_block(block.to_fc_bytes()?).await?;
    }
    assert!(
        node.writer.savanna_head().is_some(),
        "crossed the Savanna switch"
    );

    // A new connection from the same host: the budget is the host's.
    let (mut peer, _) = connect_peer(node.p2p_local_addr().unwrap(), chain_id, 0x92).await;
    let failing = unauthorized_at(chain_id, &timing, blocks.last().unwrap(), "grace")?;
    write_payload(&mut peer, &trx_frame(&failing)?).await?;
    dropped_for_host_budget(&node, 2).await?;
    assert_eq!(node.mempool_len().await?, 0);

    drop(peer);
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// `send_read_only_transaction` is answered on the head before the Savanna switch: the
/// caller gets the trace, and the transaction is neither queued nor relayed. A read-only
/// transaction with an action that writes is refused. Neither changes the head state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_read_only_transactions_are_answered_and_leave_nothing() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let node = chain.start_node(tmp.path(), |_| {}).await?;
    chain.advance(&[&node], 4).await?;
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");
    let (mut peer, _) = connect_peer(node.p2p_local_addr().unwrap(), chain.chain_id(), 0x91).await;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();
    let before = head_state_digest(&node, tmp.path().join("before.bin")).await?;

    // An action of an account without code runs nothing. A read-only transaction is not
    // signed and its actions name no authorization.
    let hello = antelope_primitives::Action {
        account: Name::from_str("eosio")?,
        name: Name::from_str("hello")?,
        authorization: Vec::new(),
        data: Vec::new(),
    };
    let read_only = chain.read_only_trx(vec![hello])?;
    let (status, body) = post_chain_api(
        &client,
        &base,
        "send_read_only_transaction",
        serde_json::json!({ "transaction": packed_json(&read_only)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["transaction_id"], trx_id(&read_only)?, "{body}");
    let trace = &body["processed"];
    assert_eq!(trace["receipt"]["status"], "executed", "{body}");
    assert_eq!(
        trace["block_num"],
        chain.parent.block_num() + 1,
        "runs in the pending block: {body}"
    );
    assert_eq!(trace["action_traces"][0]["act"]["name"], "hello", "{body}");

    let mut create = newaccount_actions(&chain.key, &["dave"])?;
    create[0].authorization.clear();
    let writing = chain.read_only_trx(create)?;
    let (status, body) = post_chain_api(
        &client,
        &base,
        "send_read_only_transaction",
        serde_json::json!({ "transaction": packed_json(&writing)? }),
    )
    .await?;
    assert_eq!((status, error_code(&body)), (500, 3_050_000), "{body}");

    assert_eq!(node.mempool_len().await?, 0, "nothing is queued");
    assert_eq!(
        head_state_digest(&node, tmp.path().join("after.bin")).await?,
        before,
        "a read-only transaction changed the head state"
    );

    // The first transaction the peer receives is the first one sent to be included.
    let sent = chain.trx(&["erin"])?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&sent)?).await?;
    assert_eq!(status, 202, "{body}");
    assert_eq!(
        next_relayed_trx(&mut peer, FAKE_IO).await,
        Some(sent.to_fc_bytes()?.len()),
        "no read-only transaction was relayed before it"
    );
    assert_eq!(
        next_relayed_trx(&mut peer, Duration::from_millis(300)).await,
        None
    );
    assert_eq!(node.mempool_len().await?, 1);

    drop(peer);
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// A transaction that both branches of a fork include stays included across the switch
/// between them: the block dropped with it does not leave it pending, and a new push of it
/// is a duplicate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_pool_keeps_a_transaction_of_both_branches_included() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let node = chain.start_node(tmp.path(), |_| {}).await?;
    chain.advance(&[&node], 4).await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = reqwest::Client::new();

    let trx = chain.trx(&["dave"])?;
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&trx)?).await?;
    assert_eq!(status, 202, "{body}");
    assert_eq!(node.mempool_len().await?, 1);
    let receipt = &body["processed"]["receipt"];
    let header = antelope_primitives::TransactionReceiptHeader {
        status: antelope_primitives::TransactionStatus::Executed,
        cpu_usage_us: u32::try_from(receipt["cpu_usage_us"].as_u64().context("cpu")?)?,
        net_usage_words: antelope_primitives::VarUint32(u32::try_from(
            receipt["net_usage_words"].as_u64().context("net")?,
        )?),
    };

    // Two blocks on the same parent carry the transaction. Of two heads of one height the
    // greater id is selected, so the second is given a slot that makes its id the smaller:
    // it stays a side branch until a block extends it.
    let parent = chain.fork()?;
    let with_trx = chain.block_with(1, &[(&trx, header)])?;
    let (mut fork, side) = (2..)
        .find_map(|slots| {
            let mut fork = parent.fork().ok()?;
            let side = fork.block_with(slots, &[(&trx, header)]).ok()?;
            (side.block_id().ok()? < with_trx.block_id().ok()?).then_some((fork, side))
        })
        .context("side block")?;
    node.apply_raw_block(with_trx.to_fc_bytes()?).await?;
    node.apply_raw_block(side.to_fc_bytes()?).await?;
    assert_eq!(node.head_state().await?.block_id, with_trx.block_id()?);
    assert_eq!(node.mempool_len().await?, 0, "the block included it");

    // The side branch grows longer: the switch drops one block with the transaction and
    // brings in another.
    let tip = fork.block()?;
    node.apply_raw_block(tip.to_fc_bytes()?).await?;
    assert_eq!(node.head_state().await?.block_id, tip.block_id()?);
    assert_eq!(
        node.mempool_len().await?,
        0,
        "the transaction is in a block of the selected branch"
    );
    let (status, body) =
        post_chain_api(&client, &base, "send_transaction", packed_json(&trx)?).await?;
    assert_eq!(
        (status, error_code(&body)),
        (409, 3_040_008),
        "a transaction included on the selected branch is a duplicate: {body}"
    );

    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

/// The transaction ids the legacy writer settles the pool with are taken from the block's
/// execution traces; they must equal the ids its receipts carry.
#[test]
fn legacy_joined_block_trx_ids_match_block_receipts() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    let genesis = resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    crate::genesis::seed_legacy_genesis_checkpoint_state(&mut state, &spec, &genesis)?;
    let (fork_db, _) = ForkDbStore::open_or_recover(tmp.path().join("fork_db.dat"))?;
    let mut follower = LegacyFollower::open_with_ship(
        state,
        spec.clone(),
        ExecutionTier::Wasmi,
        None,
        fork_db,
        None,
        None,
        &mut |_, _, _| Ok(()),
    )?;
    let bytes = include_bytes!(
        "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
    );
    let mut reader = FcReader::new(bytes);
    let _genesis_block = SignedBlock::fc_decode(&mut reader)?;
    let mut with_trxs = 0;
    while reader.remaining() != 0 {
        let block = SignedBlock::fc_decode(&mut reader)?;
        let raw = block.to_fc_bytes()?;
        follower.push(&block, &raw, &mut |_, _| Ok(()))?;
        let joined = follower.take_joined_blocks();
        assert_eq!(joined.len(), 1);
        let expected: Vec<Checksum256> = block
            .transactions
            .iter()
            .filter_map(|receipt| match &receipt.trx {
                antelope_primitives::TransactionReceiptTrx::Id(id) => Some(*id),
                antelope_primitives::TransactionReceiptTrx::Packed(packed) => {
                    packed.unpack_transaction().ok()?.id().ok()
                }
            })
            .collect();
        assert_eq!(
            joined[0].included_trx_ids,
            expected,
            "trace ids disagree with the receipts of block #{}",
            block.block_num()
        );
        with_trxs += usize::from(!expected.is_empty());
    }
    assert!(with_trxs > 0, "fixture must contain transactions");

    // A transaction the block names by ID keeps that ID even when its trace (an `eosio::onerror`
    // trace) carries the onerror transaction's ID. A packed transaction's ID is its trace's ID.
    let deferred = Checksum256([0x11; 32]);
    let onerror = Checksum256([0x22; 33 - 1]);
    let mut block = SignedBlock {
        signed_header: antelope_primitives::SignedBlockHeader {
            header: BlockHeader::default(),
            producer_signature: WireSignature::K1([0; 65]),
        },
        transactions: vec![antelope_primitives::TransactionReceipt {
            header: antelope_primitives::TransactionReceiptHeader {
                status: antelope_primitives::TransactionStatus::SoftFail,
                cpu_usage_us: 0,
                net_usage_words: antelope_primitives::VarUint32(0),
            },
            trx: antelope_primitives::TransactionReceiptTrx::Id(deferred),
        }],
        block_extensions: Vec::new(),
    };
    let trace = |id: Checksum256| antelope_chain::TransactionTrace {
        id,
        block_num: 0,
        block_time: BlockSlot(0),
        receipt: None,
        net_usage: 0,
        scheduled: true,
        action_traces: Vec::new(),
    };
    let mut traces = antelope_chain::exec::LegacyBlockTraces {
        onblock_trace: None,
        onblock_trace_extras: None,
        transaction_traces: vec![trace(onerror)],
        ship_trace_extras: Vec::new(),
        no_dup_deferred_id_active: false,
        rule_flags: Default::default(),
        tx_access_records: Vec::new(),
    };
    assert_eq!(
        super::legacy_follower::included_trx_ids(&block, &traces).unwrap(),
        vec![deferred],
        "an ID receipt must use the block's ID, not the onerror trace ID"
    );
    // A block whose traces do not match its receipts in number is refused, not truncated.
    traces.transaction_traces.clear();
    let mismatch = super::legacy_follower::included_trx_ids(&block, &traces)
        .expect_err("missing trace for a receipt must be refused");
    assert!(
        mismatch.to_string().contains("1 receipts"),
        "unexpected error: {mismatch}"
    );
    let key = antelope_crypto::PrivateKey::from_k1_bytes([7; 32])?;
    let packed = newaccount_trx(
        spec.network.chain_id,
        &spec.timing,
        &BlockHeader::default(),
        &key,
        &key,
        &["dave"],
        30,
    )?;
    let packed_id = packed.id()?;
    traces.transaction_traces = vec![trace(packed_id)];
    block.transactions[0].trx =
        antelope_primitives::TransactionReceiptTrx::Packed(Box::new(packed));
    assert_eq!(
        super::legacy_follower::included_trx_ids(&block, &traces).unwrap(),
        vec![packed_id],
        "a packed receipt must use the ID its trace carries"
    );
    Ok(())
}

/// Extracts the [`antelope_primitives::TransactionReceiptHeader`] reported by a chain API
/// transaction response (`compute_transaction`, `send_transaction`, `push_transaction`).
fn receipt_header_from_response(
    body: &serde_json::Value,
) -> Result<antelope_primitives::TransactionReceiptHeader> {
    let receipt = &body["processed"]["receipt"];
    Ok(antelope_primitives::TransactionReceiptHeader {
        status: antelope_primitives::TransactionStatus::Executed,
        cpu_usage_us: u32::try_from(receipt["cpu_usage_us"].as_u64().context("cpu")?)?,
        net_usage_words: antelope_primitives::VarUint32(u32::try_from(
            receipt["net_usage_words"].as_u64().context("net")?,
        )?),
    })
}

/// Legacy DPoS `head` mode observes reversible head writes before LIB advances, atomically
/// switches to the winning branch on a fork switch (never exposing losing-branch or torn state),
/// and reports live subjective CPU billing in `get_account`, while `irreversible` mode stays
/// strictly at LIB throughout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_head_mode_sees_reversible_writes_and_switches_forks_while_irreversible_stays_at_lib()
-> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let head_node = chain
        .start_node_with(&tmp.path().join("head"), |_, prod, _| {
            prod.http_read_mode = HttpReadMode::Head;
            prod.subjective_billing.disable_subjective_api_billing = false;
        })
        .await?;
    let irr_node = chain
        .start_node_with(&tmp.path().join("irr"), |_, prod, _| {
            prod.http_read_mode = HttpReadMode::Irreversible;
        })
        .await?;
    chain.advance(&[&head_node, &irr_node], 4).await?;
    assert!(
        head_node.writer.savanna_head().is_none(),
        "still legacy DPoS"
    );

    let head_base = format!("http://{}/v1/chain", head_node.http_local_addr().unwrap());
    let irr_base = format!("http://{}/v1/chain", irr_node.http_local_addr().unwrap());
    let client = reqwest::Client::new();

    // Fork at block #5 before branch A creates `alice` in reversible block #6.
    let parent_fork = chain.fork()?;
    let trx_alice = chain.trx(&["alice"])?;
    let (status, body) = post_chain_api(
        &client,
        &head_base,
        "compute_transaction",
        serde_json::json!({ "transaction": packed_json(&trx_alice)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    let header_a = receipt_header_from_response(&body)?;

    let blk_a = chain.block_with(1, &[(&trx_alice, header_a)])?;
    let raw_a = blk_a.to_fc_bytes()?;
    head_node.apply_raw_block(raw_a.clone()).await?;
    irr_node.apply_raw_block(raw_a).await?;
    assert_eq!(head_node.head_state().await?.block_num, 6);
    assert_eq!(head_node.committed_lib_block_num(), 5);

    // `head` mode sees reversible account `alice` before LIB advances; `irreversible` stays at #5.
    let (status, alice_head) = post_chain_api(
        &client,
        &head_base,
        "get_account",
        serde_json::json!({ "account_name": "alice" }),
    )
    .await?;
    assert_eq!(
        status, 200,
        "reversible write must be visible in head mode: {alice_head}"
    );
    assert_eq!(alice_head["head_block_num"], 6);

    let (status, eosio_irr) = post_chain_api(
        &client,
        &irr_base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{eosio_irr}");
    assert_eq!(
        eosio_irr["head_block_num"], 5,
        "irreversible mode reads LIB"
    );
    let (status, alice_irr) = post_chain_api(
        &client,
        &irr_base,
        "get_account",
        serde_json::json!({ "account_name": "alice" }),
    )
    .await?;
    assert_eq!(
        status, 400,
        "irreversible mode must not see reversible-only account: {alice_irr}"
    );

    // Apply a losing empty side block at height #6 (smaller ID so branch A remains selected).
    let (mut fork, side_b) = (2..)
        .find_map(|slots| {
            let mut fork = parent_fork.fork().ok()?;
            let side = fork.block_with(slots, &[]).ok()?;
            (side.block_id().ok()? < blk_a.block_id().ok()?).then_some((fork, side))
        })
        .context("losing side block")?;
    let raw_side = side_b.to_fc_bytes()?;
    head_node.apply_raw_block(raw_side.clone()).await?;
    irr_node.apply_raw_block(raw_side).await?;
    assert_eq!(head_node.head_state().await?.block_id, blk_a.block_id()?);
    let (status, still_alice) = post_chain_api(
        &client,
        &head_base,
        "get_account",
        serde_json::json!({ "account_name": "alice" }),
    )
    .await?;
    assert_eq!(
        status, 200,
        "non-winning side block must not displace head reads: {still_alice}"
    );

    // Extend branch B to height #7 with `bob` — triggers fork switch from A to B.
    // LIB advances to #6 (`side_b`, empty), while reversible head #7 (`tip_b`) has `bob` only.
    let trx_bob = fork.trx(&["bob"])?;
    let tip_b = fork.block_with(1, &[(&trx_bob, header_a)])?;
    let raw_tip = tip_b.to_fc_bytes()?;
    head_node.apply_raw_block(raw_tip.clone()).await?;
    irr_node.apply_raw_block(raw_tip).await?;
    assert_eq!(head_node.head_state().await?.block_id, tip_b.block_id()?);
    assert_eq!(head_node.committed_lib_block_num(), 6);

    // After fork switch: `alice` is cleanly gone, `bob` is visible at head #7.
    let (status, alice_after) = post_chain_api(
        &client,
        &head_base,
        "get_account",
        serde_json::json!({ "account_name": "alice" }),
    )
    .await?;
    assert_eq!(
        status, 400,
        "losing branch account must vanish on fork switch: {alice_after}"
    );
    let (status, bob_after) = post_chain_api(
        &client,
        &head_base,
        "get_account",
        serde_json::json!({ "account_name": "bob" }),
    )
    .await?;
    assert_eq!(
        status, 200,
        "winning branch account must appear on fork switch: {bob_after}"
    );
    assert_eq!(bob_after["head_block_num"], 7);

    // `irreversible` mode stays cleanly at LIB #6 (`side_b`), seeing neither `alice` nor `bob`.
    let (status, eosio_irr) = post_chain_api(
        &client,
        &irr_base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{eosio_irr}");
    assert_eq!(eosio_irr["head_block_num"], 6);
    for name in ["alice", "bob"] {
        let (status, body) = post_chain_api(
            &client,
            &irr_base,
            "get_account",
            serde_json::json!({ "account_name": name }),
        )
        .await?;
        assert_eq!(
            status, 400,
            "irreversible mode must not see unfinalized {name}: {body}"
        );
    }

    // Speculative API transaction bills `eosio` subjectively; legacy head-mode `get_account`
    // surfaces live `subjective_cpu_bill_limit.used`, while `irreversible` stays zero.
    let trx_charlie = fork.trx(&["charlie"])?;
    let (status, body) = post_chain_api(
        &client,
        &head_base,
        "send_transaction",
        packed_json(&trx_charlie)?,
    )
    .await?;
    assert_eq!(status, 202, "{body}");
    let (status, eosio_head) = post_chain_api(
        &client,
        &head_base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{eosio_head}");
    assert!(
        eosio_head["subjective_cpu_bill_limit"]["used"]
            .as_i64()
            .is_some_and(|used| used > 0),
        "legacy head-mode get_account should report live subjective CPU bill: {eosio_head}"
    );
    let (status, eosio_irr) = post_chain_api(
        &client,
        &irr_base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{eosio_irr}");
    assert_eq!(eosio_irr["subjective_cpu_bill_limit"]["used"], 0);

    for node in [head_node, irr_node] {
        node.shutdown();
        node.wait_stopped().await?;
    }
    Ok(())
}

/// Minimal valid WASM contract that imports `env.prints(i32)` and prints the NUL-terminated
/// `msg` stored at linear memory offset 0 on every action, performing zero DB writes so it
/// executes cleanly in signed, dry-run (`compute_transaction`), and read-only transactions.
fn prints_console_wasm(msg: &[u8]) -> Vec<u8> {
    assert!(
        msg.ends_with(&[0]),
        "prints expects a NUL-terminated string"
    );
    fn section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
        out.push(id);
        out.push(u8::try_from(payload.len()).expect("tiny wasm section"));
        out.extend_from_slice(payload);
    }
    let mut module = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    // Type 0: apply(i64, i64, i64) -> (); Type 1: prints(i32) -> ()
    section(
        1,
        &[2, 0x60, 3, 0x7e, 0x7e, 0x7e, 0, 0x60, 1, 0x7f, 0],
        &mut module,
    );
    // Import env.prints : func type 1 (func idx 0)
    let mut imports = vec![1, 3];
    imports.extend_from_slice(b"env");
    imports.push(6);
    imports.extend_from_slice(b"prints");
    imports.extend_from_slice(&[0, 1]);
    section(2, &imports, &mut module);
    // Defined func 1 = apply : type 0
    section(3, &[1, 0], &mut module);
    // One page of linear memory
    section(5, &[1, 0, 1], &mut module);
    // Exports: "memory" -> mem 0, "apply" -> func 1
    let mut exports = vec![2, 6];
    exports.extend_from_slice(b"memory");
    exports.extend_from_slice(&[2, 0, 5]);
    exports.extend_from_slice(b"apply");
    exports.extend_from_slice(&[0, 1]);
    section(7, &exports, &mut module);
    // Code: 0 locals, i32.const 0, call 0 (prints), end
    let body = [0u8, 0x41, 0, 0x10, 0, 0x0b];
    let mut code = vec![1, body.len() as u8];
    code.extend_from_slice(&body);
    section(10, &code, &mut module);
    // Data: active segment in mem 0 at i32.const 0 carrying `msg`
    let mut data = vec![
        1,
        0,
        0x41,
        0,
        0x0b,
        u8::try_from(msg.len()).expect("short msg"),
    ];
    data.extend_from_slice(msg);
    section(11, &data, &mut module);
    module
}

/// Legacy speculative execution (`push_transaction`, `compute_transaction`,
/// `send_read_only_transaction`) honors `--contracts-console`, while legacy block replay and
/// SHiP trace bytes stay 100% unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_speculative_contracts_console_captures_output_without_affecting_ship() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let ship_on_dir = tmp.path().join("ship-on");
    let ship_off_dir = tmp.path().join("ship-off");
    let console_on = chain
        .start_node_with(&tmp.path().join("on"), |cfg, _, _| {
            cfg.contracts_console = true;
            cfg.ship_dir = Some(ship_on_dir.clone());
            cfg.ship_retain_blocks = 0;
        })
        .await?;
    let console_off = chain
        .start_node_with(&tmp.path().join("off"), |cfg, _, _| {
            cfg.contracts_console = false;
            cfg.ship_dir = Some(ship_off_dir.clone());
            cfg.ship_retain_blocks = 0;
        })
        .await?;
    chain.advance(&[&console_on, &console_off], 2).await?;
    assert!(
        console_on.writer.savanna_head().is_none(),
        "still legacy DPoS"
    );

    let base_on = format!("http://{}/v1/chain", console_on.http_local_addr().unwrap());
    let base_off = format!("http://{}/v1/chain", console_off.http_local_addr().unwrap());
    let client = reqwest::Client::new();

    // 1. Create account `dave` in block #4.
    let create_dave = chain.trx(&["dave"])?;
    let (status, body) = post_chain_api(
        &client,
        &base_on,
        "compute_transaction",
        serde_json::json!({ "transaction": packed_json(&create_dave)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    let create_blk =
        chain.block_with(1, &[(&create_dave, receipt_header_from_response(&body)?)])?;
    let raw_create = create_blk.to_fc_bytes()?;
    console_on.apply_raw_block(raw_create.clone()).await?;
    console_off.apply_raw_block(raw_create).await?;

    // 2. Deploy `prints_console_wasm` onto `dave` in block #5.
    let eosio = antelope_chain::EOSIO_ACCOUNT;
    let dave = Name::from_str("dave")?;
    let wasm = prints_console_wasm(b"hello-console\0");
    let mut setcode_data = dave.to_fc_bytes()?;
    setcode_data.extend([0u8, 0]); // vmtype, vmversion
    setcode_data.extend(antelope_primitives::VarUint32(wasm.len() as u32).to_fc_bytes()?);
    setcode_data.extend(wasm);
    let setcode_action = antelope_primitives::Action {
        account: eosio,
        name: Name::from_str("setcode")?,
        authorization: vec![
            antelope_primitives::PermissionLevel {
                actor: dave,
                permission: Name::from_str("active")?,
            },
            antelope_primitives::PermissionLevel {
                actor: eosio,
                permission: Name::from_str("active")?,
            },
        ],
        data: setcode_data,
    };
    let setcode_trx = signed_trx(
        chain.chain_id(),
        &chain.spec.timing,
        &chain.parent,
        &chain.key,
        vec![setcode_action.clone()],
        30,
    )?;
    let (status, body) = post_chain_api(
        &client,
        &base_on,
        "compute_transaction",
        serde_json::json!({ "transaction": packed_json(&setcode_trx)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    let setcode_seq = chain.history.len() as u64 + chain.user_actions + 1;
    let setcode_receipt = antelope_primitives::ActionReceipt {
        receiver: eosio,
        act_digest: setcode_action.digest_legacy()?,
        global_sequence: setcode_seq,
        recv_sequence: setcode_seq,
        auth_sequence: [(dave, 1), (eosio, setcode_seq)].into(),
        code_sequence: antelope_primitives::VarUint32(0),
        abi_sequence: antelope_primitives::VarUint32(0),
    };
    let setcode_blk = chain.block_with_receipts(
        1,
        &[(&setcode_trx, receipt_header_from_response(&body)?)],
        &[setcode_receipt],
    )?;
    let raw_setcode = setcode_blk.to_fc_bytes()?;
    console_on.apply_raw_block(raw_setcode.clone()).await?;
    console_off.apply_raw_block(raw_setcode).await?;

    // 3. Call `dave::hi` through all three speculative HTTP endpoints on both nodes.
    let hi_signed_action = antelope_primitives::Action {
        account: dave,
        name: Name::from_str("hi")?,
        authorization: vec![antelope_primitives::PermissionLevel {
            actor: eosio,
            permission: Name::from_str("active")?,
        }],
        data: Vec::new(),
    };
    let signed_hi = signed_trx(
        chain.chain_id(),
        &chain.spec.timing,
        &chain.parent,
        &chain.key,
        vec![hi_signed_action.clone()],
        30,
    )?;
    let hi_ro_action = antelope_primitives::Action {
        account: dave,
        name: Name::from_str("hi")?,
        authorization: Vec::new(),
        data: Vec::new(),
    };
    let ro_hi = chain.read_only_trx(vec![hi_ro_action])?;

    for (label, base, expected_console) in [
        ("contracts_console=true", &base_on, "hello-console"),
        ("contracts_console=false", &base_off, ""),
    ] {
        let (status, compute_body) = post_chain_api(
            &client,
            base,
            "compute_transaction",
            serde_json::json!({ "transaction": packed_json(&signed_hi)? }),
        )
        .await?;
        assert_eq!(status, 200, "{label} compute_transaction: {compute_body}");
        assert_eq!(
            compute_body["processed"]["action_traces"][0]["console"], expected_console,
            "{label} compute_transaction console"
        );

        let (status, ro_body) = post_chain_api(
            &client,
            base,
            "send_read_only_transaction",
            serde_json::json!({ "transaction": packed_json(&ro_hi)? }),
        )
        .await?;
        assert_eq!(status, 200, "{label} send_read_only_transaction: {ro_body}");
        assert_eq!(
            ro_body["processed"]["action_traces"][0]["console"], expected_console,
            "{label} send_read_only_transaction console"
        );

        let (status, push_body) =
            post_chain_api(&client, base, "push_transaction", packed_json(&signed_hi)?).await?;
        assert_eq!(status, 202, "{label} push_transaction: {push_body}");
        assert_eq!(
            push_body["processed"]["action_traces"][0]["console"], expected_console,
            "{label} push_transaction console"
        );
    }

    // 4. Include `signed_hi` in block #6 and verify block replay + SHiP traces stay identical
    //    and unaffected by `--contracts-console`.
    let (status, body) = post_chain_api(
        &client,
        &base_on,
        "compute_transaction",
        serde_json::json!({ "transaction": packed_json(&signed_hi)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    let hi_seq = chain.history.len() as u64 + chain.user_actions + 1;
    let hi_receipt = antelope_primitives::ActionReceipt {
        receiver: dave,
        act_digest: hi_signed_action.digest_legacy()?,
        global_sequence: hi_seq,
        recv_sequence: 1,
        auth_sequence: [(eosio, hi_seq)].into(),
        code_sequence: antelope_primitives::VarUint32(1),
        abi_sequence: antelope_primitives::VarUint32(0),
    };
    let hi_blk = chain.block_with_receipts(
        1,
        &[(&signed_hi, receipt_header_from_response(&body)?)],
        &[hi_receipt],
    )?;
    let hi_height = hi_blk.block_num();
    let raw_hi = hi_blk.to_fc_bytes()?;
    let res_on = console_on.apply_raw_block(raw_hi.clone()).await?;
    let res_off = console_off.apply_raw_block(raw_hi).await?;
    assert_eq!(res_on.block_id, res_off.block_id);
    assert_eq!(res_on.action_mroot, res_off.action_mroot);

    let ship_on = console_on.ship_archive().context("missing ship_on")?;
    let ship_off = console_off.ship_archive().context("missing ship_off")?;
    ship_on.flush_async().await;
    ship_off.flush_async().await;
    let rec_on = ship_on
        .get_block(hi_height)
        .context("missing SHiP block on console_on")?;
    let rec_off = ship_off
        .get_block(hi_height)
        .context("missing SHiP block on console_off")?;
    assert_eq!(rec_on.block_id, rec_off.block_id);
    assert_eq!(
        rec_on.traces, rec_off.traces,
        "legacy block replay SHiP traces must not change with --contracts-console"
    );
    assert_eq!(
        rec_on.deltas, rec_off.deltas,
        "legacy block replay SHiP deltas must not change with --contracts-console"
    );
    let trace_bytes = rec_on
        .traces
        .as_deref()
        .context("missing SHiP trace bytes")?;
    assert!(
        !trace_bytes
            .windows(b"hello-console".len())
            .any(|w| w == b"hello-console"),
        "applied legacy block SHiP traces must not carry speculative console output"
    );

    for node in [console_on, console_off] {
        node.shutdown();
        node.wait_stopped().await?;
    }
    Ok(())
}

/// Issue #235 end-to-end HTTP test covering:
/// 1. Default `read_mode = "head"` rolls back speculative runs and rejects dependent pending txs.
/// 2. Opt-in `read_mode = "speculative"` keeps accepted signed non-dry-run pending writes applied:
///    dependent pending pair (`eosio` -> `dave`, then `dave` -> `erin`) succeeds, HTTP reads see
///    pending writes while `get_info` stays at canonical head, and `compute_transaction` /
///    `send_read_only_transaction` NEVER squash.
/// 3. Pool limits (`max_mempool_trxs = 1`) reject overflow txs without leaving writes squashed.
/// 4. Predecessor expiry + pending-block rebuild removes expired predecessor writes AND never
///    double-charges subjective CPU billing for surviving transactions.
/// 5. Post-block head state digest is 100% identical to a quiet follower that never saw any txs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_235_http_read_mode_speculative_dependent_trxs_pool_eviction_and_no_double_billing()
-> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let sb_cfg = || antelope_chain::SubjectiveBillingConfig {
        disable_subjective_billing: false,
        disable_subjective_api_billing: false,
        disable_subjective_p2p_billing: false,
        ..antelope_chain::SubjectiveBillingConfig::default()
    };
    let head_node = chain
        .start_node_with(&tmp.path().join("head"), |_, prod, _| {
            prod.http_read_mode = HttpReadMode::Head;
            prod.subjective_billing = sb_cfg();
        })
        .await?;
    let spec_node = chain
        .start_node_with(&tmp.path().join("spec"), |_, prod, _| {
            prod.http_read_mode = HttpReadMode::Speculative;
            prod.subjective_billing = sb_cfg();
        })
        .await?;
    let capped_node = chain
        .start_node_with(&tmp.path().join("capped"), |_, prod, _| {
            prod.http_read_mode = HttpReadMode::Speculative;
            prod.max_mempool_trxs = 1;
            prod.subjective_billing = sb_cfg();
        })
        .await?;
    let quiet_node = chain.start_node(&tmp.path().join("quiet"), |_| {}).await?;

    chain
        .advance(&[&head_node, &spec_node, &capped_node, &quiet_node], 4)
        .await?;

    let client = reqwest::Client::new();
    let head_base = format!("http://{}/v1/chain", head_node.http_local_addr().unwrap());
    let spec_base = format!("http://{}/v1/chain", spec_node.http_local_addr().unwrap());
    let capped_base = format!("http://{}/v1/chain", capped_node.http_local_addr().unwrap());

    let newaccount_by = |chain: &OwnChain,
                         creator: &str,
                         new_acct: &str,
                         exp_sec: i64|
     -> Result<PackedTransaction> {
        let creator_name = Name::from_str(creator)?;
        let auth = antelope_chain::Authority {
            threshold: 1,
            keys: vec![antelope_primitives::KeyWeight {
                key: chain.key.public_key(),
                weight: 1,
            }],
            accounts: Vec::new(),
            waits: Vec::new(),
        };
        let mut data = creator_name.to_fc_bytes()?;
        data.extend(Name::from_str(new_acct)?.to_fc_bytes()?);
        data.extend(auth.to_fc_bytes()?);
        data.extend(auth.to_fc_bytes()?);
        let act = antelope_primitives::Action {
            account: Name::from_str("eosio")?,
            name: Name::from_str("newaccount")?,
            authorization: vec![antelope_primitives::PermissionLevel {
                actor: creator_name,
                permission: Name::from_str("active")?,
            }],
            data,
        };
        signed_trx(
            chain.chain_id(),
            &chain.spec.timing,
            &chain.parent,
            &chain.key,
            vec![act],
            exp_sec,
        )
    };

    let tx1 = newaccount_by(&chain, "eosio", "dave", 30)?;
    let tx2 = newaccount_by(&chain, "dave", "erin", 30)?;
    let tx_dry = newaccount_by(&chain, "eosio", "frank", 30)?;
    let tx_ro = chain.read_only_trx(vec![antelope_primitives::Action {
        account: Name::from_str("eosio")?,
        name: Name::from_str("hello")?,
        authorization: Vec::new(),
        data: Vec::new(),
    }])?;

    // 1. Default `head` mode: tx1 succeeds (rolled back), get_account("dave") fails,
    //    and dependent tx2 is rejected.
    let (status, body) =
        post_chain_api(&client, &head_base, "send_transaction", packed_json(&tx1)?).await?;
    assert_eq!(status, 202, "{body}");
    let (status, _) = post_chain_api(
        &client,
        &head_base,
        "get_account",
        serde_json::json!({ "account_name": "dave" }),
    )
    .await?;
    assert_ne!(
        status, 200,
        "head mode must not expose rolled-back pending account"
    );
    let (status, body) =
        post_chain_api(&client, &head_base, "send_transaction", packed_json(&tx2)?).await?;
    assert_ne!(
        status, 202,
        "dependent tx2 must fail in default head mode: {body}"
    );

    // 2. Opt-in `speculative` mode: tx1 squashes, get_account sees `dave`, get_info stays at head,
    //    dry_run & read_only NEVER squash, and dependent tx2 succeeds!
    let canonical_head_num = chain.parent.block_num();
    let (status, body) =
        post_chain_api(&client, &spec_base, "send_transaction", packed_json(&tx1)?).await?;
    assert_eq!(status, 202, "{body}");
    let (status, info_body) =
        post_chain_api(&client, &spec_base, "get_info", serde_json::json!({})).await?;
    assert_eq!(status, 200, "{info_body}");
    assert_eq!(
        info_body["head_block_num"].as_u64(),
        Some(u64::from(canonical_head_num)),
        "get_info must continue reporting canonical head block"
    );
    let (status, dave_body) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "dave" }),
    )
    .await?;
    assert_eq!(
        status, 200,
        "speculative mode HTTP read must see pending dave: {dave_body}"
    );

    let (status, body) = post_chain_api(
        &client,
        &spec_base,
        "compute_transaction",
        serde_json::json!({ "transaction": packed_json(&tx_dry)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");
    let (status, _) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "frank" }),
    )
    .await?;
    assert_ne!(
        status, 200,
        "compute_transaction (dry_run) must never squash"
    );

    let (status, body) = post_chain_api(
        &client,
        &spec_base,
        "send_read_only_transaction",
        serde_json::json!({ "transaction": packed_json(&tx_ro)? }),
    )
    .await?;
    assert_eq!(status, 200, "{body}");

    let (status, body) =
        post_chain_api(&client, &spec_base, "send_transaction", packed_json(&tx2)?).await?;
    assert_eq!(
        status, 202,
        "dependent tx2 must succeed in speculative mode: {body}"
    );
    let (status, erin_body) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "erin" }),
    )
    .await?;
    assert_eq!(
        status, 200,
        "speculative mode HTTP read must see pending erin: {erin_body}"
    );

    // 3. Pool limit (`max_mempool_trxs = 1`) rejects tx2 without squashing it!
    let (status, body) = post_chain_api(
        &client,
        &capped_base,
        "send_transaction",
        packed_json(&tx1)?,
    )
    .await?;
    assert_eq!(status, 202, "{body}");
    let (status, body) = post_chain_api(
        &client,
        &capped_base,
        "send_transaction",
        packed_json(&tx2)?,
    )
    .await?;
    assert_ne!(status, 202, "pool-full tx2 must be rejected: {body}");
    assert!(
        body.to_string().contains("transaction pool is full"),
        "{body}"
    );
    let (status, _) = post_chain_api(
        &client,
        &capped_base,
        "get_account",
        serde_json::json!({ "account_name": "erin" }),
    )
    .await?;
    assert_ne!(
        status, 200,
        "rejected pool-full tx2 must not remain squashed"
    );

    // 4. Advance canonical blocks (clears previous pending block cleanly) and test predecessor
    //    expiry + rebuild with ZERO double-charging of subjective billing!
    chain
        .advance(&[&head_node, &spec_node, &capped_node, &quiet_node], 2)
        .await?;
    assert_eq!(
        head_state_digest(&spec_node, tmp.path().join("spec_mid.bin")).await?,
        head_state_digest(&quiet_node, tmp.path().join("quiet_mid.bin")).await?,
        "post-block digest mismatch after speculative pending pair"
    );

    // Clear previous pending pool by advancing past the 30s expiration of tx1/tx2 (65 blocks = 32.5s),
    // then push `tx_keep` (`eosio` creates `keeper`, exp +30s) followed by `tx_short` (`keeper`
    // creates `shorty`, exp +1s). Because `eosio` ONLY authorizes `tx_keep` (which survives),
    // `eosio`'s subjective CPU bill MUST remain strictly identical (`used_after == used_before`)
    // across the pending-block rebuild after `tx_short` expires!
    chain
        .advance(&[&head_node, &spec_node, &capped_node, &quiet_node], 65)
        .await?;
    let tx_keep = newaccount_by(&chain, "eosio", "keeper", 30)?;
    let tx_short = newaccount_by(&chain, "keeper", "shorty", 1)?;
    let (status, body) = post_chain_api(
        &client,
        &spec_base,
        "send_transaction",
        packed_json(&tx_keep)?,
    )
    .await?;
    assert_eq!(status, 202, "{body}");
    let (status, body) = post_chain_api(
        &client,
        &spec_base,
        "send_transaction",
        packed_json(&tx_short)?,
    )
    .await?;
    assert_eq!(status, 202, "{body}");

    let (status, eosio_before) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{eosio_before}");
    let used_before = eosio_before["subjective_cpu_bill_limit"]["used"]
        .as_u64()
        .context("missing subjective_cpu_bill_limit.used")?;
    assert!(
        used_before > 0,
        "eosio must be subjectively billed: {eosio_before}"
    );

    // Advance 4 blocks (2 seconds): `tx_short` (exp +1s) expires; `tx_keep` (exp +30s) survives!
    chain
        .advance(&[&head_node, &spec_node, &capped_node, &quiet_node], 4)
        .await?;
    // Push a dependent tx authorized ONLY by `keeper` (not `eosio`!). That triggers pending-block
    // rebuild of `tx_keep` (with `skip_subjective_billing: true`) while dropping expired `tx_short`.
    let tx_dep = newaccount_by(&chain, "keeper", "kchild", 30)?;
    let (status, body) = post_chain_api(
        &client,
        &spec_base,
        "send_transaction",
        packed_json(&tx_dep)?,
    )
    .await?;
    assert_eq!(
        status, 202,
        "dependent tx_dep must succeed after rebuild of tx_keep: {body}"
    );

    // Expired `shorty` MUST NOT exist; surviving `keeper` & `kchild` MUST exist.
    let (status, _) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "shorty" }),
    )
    .await?;
    assert_ne!(status, 200, "expired shorty must not remain applied");
    let (status, _) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "keeper" }),
    )
    .await?;
    assert_eq!(status, 200, "surviving tx_keep must be rebuilt");
    let (status, _) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "kchild" }),
    )
    .await?;
    assert_eq!(status, 200, "dependent tx_dep must be applied");

    // Subjective billing for `eosio` MUST be strictly identical (no double-charge on rebuild)!
    let (status, eosio_after) = post_chain_api(
        &client,
        &spec_base,
        "get_account",
        serde_json::json!({ "account_name": "eosio" }),
    )
    .await?;
    assert_eq!(status, 200, "{eosio_after}");
    let used_after = eosio_after["subjective_cpu_bill_limit"]["used"]
        .as_u64()
        .context("missing subjective_cpu_bill_limit.used after rebuild")?;
    assert_eq!(
        used_after, used_before,
        "rebuilding tx_keep must NOT double-charge eosio subjective billing (before={used_before}, after={used_after})"
    );

    // 5. Final blocks + snapshot digest comparison across all nodes.
    chain
        .advance(&[&head_node, &spec_node, &capped_node, &quiet_node], 2)
        .await?;
    let quiet_digest = head_state_digest(&quiet_node, tmp.path().join("quiet_final.bin")).await?;
    assert_eq!(
        head_state_digest(&spec_node, tmp.path().join("spec_final.bin")).await?,
        quiet_digest,
        "speculative node final state digest must match quiet follower 100%"
    );
    assert_eq!(
        head_state_digest(&head_node, tmp.path().join("head_final.bin")).await?,
        quiet_digest
    );
    assert_eq!(
        head_state_digest(&capped_node, tmp.path().join("capped_final.bin")).await?,
        quiet_digest
    );

    for node in [head_node, spec_node, capped_node, quiet_node] {
        node.shutdown();
        node.wait_stopped().await?;
    }
    Ok(())
}

/// Issue #235: Direct `PendingTrxPool::evict_permanent` while a speculative pending block is open
/// MUST abort and rebuild pending state on the next writer call:
/// - the evicted predecessor's writes (`dave`) are completely undone,
/// - dependents of the evicted predecessor (`erin`) fail replay and are evicted from the pool,
/// - unrelated surviving transactions (`keeper`) remain applied in the rebuilt pending block,
/// - subjective billing (`pending_cpu_us`) is **exactly unchanged** (never double-charged).
#[test]
fn issue_235_pool_eviction_rebuilds_pending_block_without_stale_writes_or_double_billing()
-> Result<()> {
    struct LocalLegacyHost {
        follower: LegacyFollower<antelope_state::MdbxBackend>,
        policy: antelope_chain::SpeculativeTrxPolicy,
        spec: antelope_primitives::ChainSpec,
        pool: PendingTrxPool,
        eviction_epoch: u64,
        rebuild_backoff: Option<(u32, u64, usize)>,
        rebuild_cursor: Option<PendingRebuildCursor>,
        pass_budget: Duration,
        transient_override_ids: HashSet<Checksum256>,
        execute_calls: usize,
        pending_priority: bool,
        halted: bool,
    }

    impl SpeculativeTrxHost for LocalLegacyHost {
        fn head_block_num(&self) -> u32 {
            self.follower.head().block_num()
        }
        fn chain_id(&self) -> Checksum256 {
            self.spec.network.chain_id
        }
        fn chain_spec(&self) -> &antelope_primitives::ChainSpec {
            &self.spec
        }
        fn pool_now_sec(&self) -> u32 {
            (self
                .spec
                .timing
                .slot_to_timestamp_us(self.follower.head().timestamp)
                .unwrap_or(0)
                / 1_000_000) as u32
        }
        fn pending_block_time_us(&self) -> Option<i64> {
            let pending_slot =
                BlockSlot::new(self.follower.head().timestamp.as_u32().saturating_add(1));
            self.spec.timing.slot_to_timestamp_us(pending_slot).ok()
        }
        fn trx_pool(&mut self) -> &mut PendingTrxPool {
            &mut self.pool
        }
        fn keeps_speculative_writes(&self) -> bool {
            self.follower.keeps_speculative_writes()
        }
        fn has_speculative_block(&self) -> bool {
            self.follower.has_speculative_block()
        }
        fn speculative_block_generation(&self) -> u64 {
            self.follower.speculative_block_generation()
        }
        fn pending_block_eviction_epoch(&self) -> u64 {
            self.eviction_epoch
        }
        fn set_pending_block_eviction_epoch(&mut self, epoch: u64) {
            self.eviction_epoch = epoch;
        }
        fn rebuild_backoff(&self) -> Option<(u32, u64, usize)> {
            self.rebuild_backoff
        }
        fn set_rebuild_backoff(&mut self, key: Option<(u32, u64, usize)>) {
            self.rebuild_backoff = key;
        }
        fn rebuild_cursor(&self) -> Option<PendingRebuildCursor> {
            self.rebuild_cursor
        }
        fn set_rebuild_cursor(&mut self, cursor: Option<PendingRebuildCursor>) {
            self.rebuild_cursor = cursor;
        }
        fn rebuild_pass_budget(&self) -> Duration {
            self.pass_budget
        }
        fn abort_pending_speculative_block(&mut self) -> std::result::Result<(), ChainError> {
            self.eviction_epoch = self.pool.eviction_epoch();
            self.rebuild_backoff = None;
            self.rebuild_cursor = None;
            self.follower
                .abort_pending_speculative_block()
                .map_err(|e| ChainError::LocalFault {
                    block_num: self.head_block_num(),
                    component: "legacy_speculative_pending_block".to_owned(),
                    reason: e.to_string(),
                })
        }
        fn has_pending_writer_command(&self) -> bool {
            self.pending_priority
        }
        fn trx_time_limit_us(&self, read_only: bool) -> u64 {
            if read_only {
                self.policy.read_only_max_transaction_time_us()
            } else {
                self.policy.max_transaction_time_us()
            }
        }
        fn execute_speculative_classified(
            &mut self,
            packed_trx: &PackedTransaction,
            pre_recovered: Option<&antelope_chain::PreRecoveredTx>,
            opts: &antelope_chain::SpeculativeTrxOptions,
        ) -> std::result::Result<TransactionTrace, antelope_chain::SpeculativeExecError> {
            self.execute_calls += 1;
            if !self.transient_override_ids.is_empty()
                && let Ok(trx) = packed_trx.unpack_transaction()
                && let Ok(id) = trx.id()
                && self.transient_override_ids.contains(&id)
            {
                return Err(antelope_chain::SpeculativeExecError::Transient(
                    ChainError::TxCpuUsageExceeded {
                        block_num: self.head_block_num(),
                        reason: "injected per-tx transient deferral".into(),
                    },
                ));
            }
            self.follower.push_transaction_speculative_classified(
                &mut self.policy,
                packed_trx,
                pre_recovered,
                opts,
            )
        }
        fn halt_on_local_fault(&mut self, _error: &ChainError) {
            self.halted = true;
        }
    }

    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let mut state = ChainState::open_mdbx(
        tmp.path().join("state"),
        Default::default(),
        antelope_state::ReversibleLimits::default(),
    )?;
    let genesis = resolve_legacy_spring_genesis(&chain.genesis_json, &chain.spec, None)?;
    crate::genesis::seed_legacy_genesis_chain_state(&mut state, &chain.spec, &genesis)?;
    let replay = antelope_chain::legacy_dpos::LegacyReplayState::from_genesis(
        chain.spec.clone(),
        genesis.header.timestamp,
        chain.key.public_key(),
    )?;
    let mut executor = antelope_chain::exec::LegacyBlockExecutor::new(
        ExecutionTier::Wasmi,
        &antelope_wasm_frontend::WasmConfig::SPRING_DEFAULT,
        None,
    )?;
    let block2 = chain.block_with_receipts(1, &[], &[])?;
    let _ = replay.apply_block(&mut state, &mut executor, &block2)?;
    state.commit_irreversible_with_sync(block2.block_num(), true)?;
    let forks = ForkDbStore::open(tmp.path().join("fork_db.dat"))?;
    let mut log = BlockLog::open(tmp.path().join("blocks"))?;
    let mut follower = LegacyFollower::open(
        state,
        chain.spec.clone(),
        ExecutionTier::Wasmi,
        None,
        forks,
        &mut log,
        &mut |_, _, _| Ok(()),
    )?;
    follower.set_keep_speculative_writes(true)?;

    let mut policy = antelope_chain::SpeculativeTrxPolicy::default();
    policy
        .set_subjective_billing_config(antelope_chain::SubjectiveBillingConfig {
            disable_subjective_billing: false,
            disable_subjective_api_billing: false,
            disable_subjective_p2p_billing: false,
            ..antelope_chain::SubjectiveBillingConfig::default()
        })
        .map_err(|e| anyhow!("{e}"))?;

    let mut host = LocalLegacyHost {
        follower,
        policy,
        spec: chain.spec.clone(),
        pool: PendingTrxPool::default(),
        eviction_epoch: 0,
        rebuild_backoff: None,
        rebuild_cursor: None,
        pass_budget: SPECULATIVE_REBUILD_BUDGET,
        transient_override_ids: HashSet::new(),
        execute_calls: 0,
        pending_priority: false,
        halted: false,
    };

    let newaccount_by =
        |head: &BlockHeader, creator: &str, new_acct: &str| -> Result<PackedTransaction> {
            let creator_name = Name::from_str(creator)?;
            let auth = antelope_chain::Authority {
                threshold: 1,
                keys: vec![antelope_primitives::KeyWeight {
                    key: chain.key.public_key(),
                    weight: 1,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            };
            let mut data = creator_name.to_fc_bytes()?;
            data.extend(Name::from_str(new_acct)?.to_fc_bytes()?);
            data.extend(auth.to_fc_bytes()?);
            data.extend(auth.to_fc_bytes()?);
            let act = antelope_primitives::Action {
                account: Name::from_str("eosio")?,
                name: Name::from_str("newaccount")?,
                authorization: vec![antelope_primitives::PermissionLevel {
                    actor: creator_name,
                    permission: Name::from_str("active")?,
                }],
                data,
            };
            signed_trx(
                chain.chain_id(),
                &chain.spec.timing,
                head,
                &chain.key,
                vec![act],
                30,
            )
        };

    let head0 = host.follower.head().clone();
    let tx_pred = newaccount_by(&head0, "eosio", "dave")?;
    let tx_pred_id = tx_pred.unpack_transaction()?.id()?;
    let tx_keep = newaccount_by(&head0, "eosio", "keeper")?;
    let tx_dep = newaccount_by(&head0, "dave", "erin")?;
    let tx_ro = chain.read_only_trx(vec![antelope_primitives::Action {
        account: Name::from_str("eosio")?,
        name: Name::from_str("hello")?,
        authorization: Vec::new(),
        data: Vec::new(),
    }])?;

    let api_opts = antelope_chain::SpeculativeTrxOptions::default();
    let ro_opts = antelope_chain::SpeculativeTrxOptions {
        read_only: true,
        ..antelope_chain::SpeculativeTrxOptions::default()
    };

    let (_, queued1) = handle_push_trx_in_writer_with_options(&mut host, tx_pred, None, &api_opts)?;
    let (_, queued2) =
        handle_push_trx_in_writer_with_options(&mut host, tx_keep.clone(), None, &api_opts)?;
    let (_, queued3) = handle_push_trx_in_writer_with_options(&mut host, tx_dep, None, &api_opts)?;
    assert!(queued1 && queued2 && queued3);
    assert_eq!(host.pool.len(), 3);
    assert!(host.follower.has_speculative_block());
    assert_eq!(host.follower.state().undo_depth(), 1);

    let eosio = Name::from_str("eosio")?;
    let now_us = host
        .spec
        .timing
        .slot_to_timestamp_us(host.follower.head().timestamp)?;
    let bill_before = host
        .policy
        .subjective_billing()
        .get_raw_subjective_bill(eosio, now_us);
    assert!(bill_before > 0);

    // Evict predecessor `tx_pred` directly from `PendingTrxPool`.
    assert_eq!(host.pool.evict_permanent(&[tx_pred_id]), 1);

    // 1. Read-only calls NEVER trigger a pending-block rebuild; they only abort the stale
    //    pending block (O(dirty_keys)) so evicted predecessor writes are never exposed.
    let (_, queued_ro) = handle_push_trx_in_writer_with_options(&mut host, tx_ro, None, &ro_opts)?;
    assert!(!queued_ro);
    assert!(!host.halted);
    assert!(
        !host.follower.has_speculative_block(),
        "read-only tx must abort stale pending block without triggering a rebuild"
    );
    assert_eq!(host.follower.state().undo_depth(), 0);
    assert_eq!(
        host.pool.len(),
        2,
        "read-only tx must not run rebuild or evict tx_dep yet"
    );
    assert!(
        host.follower
            .state()
            .get_account(Name::from_str("dave")?.as_u64())?
            .is_none(),
        "evicted predecessor write must not remain applied"
    );

    // 2. Duplicate signed transaction returns immediately with Duration::ZERO and NEVER rebuilds.
    let (dup_res, dup_elapsed) = push_trx_in_writer_timed(
        &mut host,
        tx_keep.clone(),
        None,
        false,
        false,
        None,
        true,
        |_| api_opts.clone(),
    );
    assert!(dup_res.is_err(), "duplicate tx_keep must be rejected");
    assert_eq!(dup_elapsed, Duration::ZERO);
    assert!(
        !host.follower.has_speculative_block(),
        "duplicate tx must not trigger pending-block rebuild"
    );

    // 2b. Unsigned and malformed-signature junk MUST be rejected BEFORE triggering any rebuild!
    let mut unsigned_junk = newaccount_by(&head0, "eosio", "junka")?;
    unsigned_junk.signatures.clear();
    let calls_before_junk = host.execute_calls;
    assert!(
        handle_push_trx_in_writer_with_options(&mut host, unsigned_junk, None, &api_opts).is_err(),
        "unsigned transaction must be rejected before rebuild"
    );
    assert_eq!(
        host.execute_calls, calls_before_junk,
        "unsigned junk must execute 0 rebuild or tx runs"
    );
    assert!(!host.follower.has_speculative_block());

    let mut bad_sig_junk = newaccount_by(&head0, "eosio", "junkb")?;
    bad_sig_junk.signatures = vec![antelope_primitives::WireSignature::K1([0x00; 65])];
    assert!(
        handle_push_trx_in_writer_with_options(&mut host, bad_sig_junk, None, &api_opts).is_err(),
        "malformed signature must be rejected before rebuild"
    );
    assert_eq!(
        host.execute_calls, calls_before_junk,
        "malformed-signature junk must execute 0 rebuild or tx runs"
    );
    assert!(!host.follower.has_speculative_block());

    // 3. When a priority consensus/lifecycle command is waiting (or pass budget is zero),
    //    rebuild yields with 0 progress AND sets zero-progress backoff so subsequent pushes at
    //    the same `(head, epoch, pool_len)` do NOT repeatedly trigger zero-progress passes!
    host.pending_priority = true;
    rebuild_pending_speculative_block(&mut host, None)?;
    assert!(
        !host.follower.has_speculative_block(),
        "rebuild must yield immediately when a priority writer command is waiting"
    );
    assert!(
        host.rebuild_backoff.is_some(),
        "zero-progress rebuild must arm backoff"
    );
    assert_eq!(host.pool.len(), 2);
    host.pending_priority = false;

    // While backed off at the same `(head, epoch, pool_len)`, pushing `tx_dep` (signed by missing
    // `dave`) fails directly without running a rebuild pass (`execute_calls` increments by 1, not 3).
    let calls_before_backed_off = host.execute_calls;
    let tx_missing = newaccount_by(&head0, "keeper", "bkoft")?;
    assert!(
        handle_push_trx_in_writer_with_options(&mut host, tx_missing, None, &api_opts).is_err(),
        "backed-off push runs against head without re-running zero-progress rebuild"
    );
    assert_eq!(
        host.execute_calls,
        calls_before_backed_off + 1,
        "zero-progress backoff must skip rebuild pass (only 1 tx execution, not rebuild)"
    );
    host.rebuild_backoff = None;

    // 3b. Injectable zero pass budget deterministically stops rebuild with 0 progress.
    host.pass_budget = Duration::ZERO;
    rebuild_pending_speculative_block(&mut host, None)?;
    assert!(!host.follower.has_speculative_block());
    assert!(host.rebuild_backoff.is_some());
    host.pass_budget = SPECULATIVE_REBUILD_BUDGET;
    host.rebuild_backoff = None;

    // 4. Next genuine signed non-duplicate transaction (`keeper` creates `kchild`) triggers
    //    rebuild: `tx_keep` is replayed (skipping subjective billing), `tx_dep` fails permanently
    //    and is evicted, and `kchild` succeeds on top of rebuilt `keeper`!
    let tx_trigger = newaccount_by(&head0, "keeper", "kchild")?;
    let (_, queued_trig) =
        handle_push_trx_in_writer_with_options(&mut host, tx_trigger, None, &api_opts)?;
    assert!(queued_trig);
    assert!(!host.halted);
    assert!(host.follower.has_speculative_block());
    assert_eq!(host.follower.state().undo_depth(), 1);

    // Evicted predecessor (`dave`) and its dependent (`erin`) MUST be gone; `keeper` & `kchild` MUST exist.
    assert!(
        host.follower
            .state()
            .get_account(Name::from_str("dave")?.as_u64())?
            .is_none(),
        "evicted predecessor write must not remain applied"
    );
    assert!(
        host.follower
            .state()
            .get_account(Name::from_str("erin")?.as_u64())?
            .is_none(),
        "dependent of evicted predecessor must not remain applied"
    );
    assert!(
        host.follower
            .state()
            .get_account(Name::from_str("keeper")?.as_u64())?
            .is_some(),
        "surviving unrelated transaction must be cleanly rebuilt"
    );
    assert!(
        host.follower
            .state()
            .get_account(Name::from_str("kchild")?.as_u64())?
            .is_some(),
        "new signed tx depending on rebuilt keeper must succeed"
    );
    assert_eq!(
        host.pool.len(),
        2,
        "only surviving tx_keep + tx_trigger remain in pool (tx_dep evicted)"
    );

    // Subjective billing for `eosio` MUST NOT double-charge on rebuild (exact equality!).
    let bill_after = host
        .policy
        .subjective_billing()
        .get_raw_subjective_bill(eosio, now_us);
    assert_eq!(
        bill_after, bill_before,
        "rebuilding pending state after pool eviction must NOT double-charge subjective billing"
    );

    // 5. Rebuild when queued transactions exceed 1 block's CPU cap: permanent failures ARE
    //    evicted, while overflow transactions past the block cap are NOT evicted (Transient).
    {
        let tmp2 = tempfile::tempdir()?;
        let mut chain2 = OwnChain::new()?;
        let mut state2 = ChainState::open_mdbx(
            tmp2.path().join("state"),
            Default::default(),
            antelope_state::ReversibleLimits::default(),
        )?;
        let genesis2 = resolve_legacy_spring_genesis(&chain2.genesis_json, &chain2.spec, None)?;
        crate::genesis::seed_legacy_genesis_chain_state(&mut state2, &chain2.spec, &genesis2)?;
        // Tighten block CPU limit so exactly 4 transactions (4 * 10_000 us <= 45_000 us) fit.
        {
            let mut blk = state2.open_block_session()?;
            let mut gp = blk
                .get_global_property()?
                .context("missing global property")?;
            gp.configuration.min_transaction_cpu_usage = 10_000;
            gp.configuration.max_block_cpu_usage = 45_000;
            blk.put_global_property(&gp)?;
            let mut rc = blk
                .get_resource_limits_config()?
                .context("missing resource limits config")?;
            rc.cpu_limit_parameters.max = 45_000;
            rc.cpu_limit_parameters.target = 22_500;
            blk.put_resource_limits_config(&rc)?;
            let mut rls = blk
                .get_resource_limits_state()?
                .context("missing resource limits state")?;
            rls.virtual_cpu_limit = 45_000;
            blk.put_resource_limits_state(&rls)?;
            blk.commit_block(1, genesis2.header.block_id()?)?;
            state2.commit_irreversible_with_sync(1, true)?;
        }
        let replay2 = antelope_chain::legacy_dpos::LegacyReplayState::from_genesis(
            chain2.spec.clone(),
            genesis2.header.timestamp,
            chain2.key.public_key(),
        )?;
        let mut executor2 = antelope_chain::exec::LegacyBlockExecutor::new(
            ExecutionTier::Wasmi,
            &antelope_wasm_frontend::WasmConfig::SPRING_DEFAULT,
            None,
        )?;
        let block2 = chain2.block_with_receipts(1, &[], &[])?;
        let _ = replay2.apply_block(&mut state2, &mut executor2, &block2)?;
        state2.commit_irreversible_with_sync(block2.block_num(), true)?;
        let forks2 = ForkDbStore::open(tmp2.path().join("fork_db.dat"))?;
        let mut log2 = BlockLog::open(tmp2.path().join("blocks"))?;
        let mut follower2 = LegacyFollower::open(
            state2,
            chain2.spec.clone(),
            ExecutionTier::Wasmi,
            None,
            forks2,
            &mut log2,
            &mut |_, _, _| Ok(()),
        )?;
        follower2.set_keep_speculative_writes(true)?;

        let mut host2 = LocalLegacyHost {
            follower: follower2,
            policy: antelope_chain::SpeculativeTrxPolicy::default(),
            spec: chain2.spec.clone(),
            pool: PendingTrxPool::default(),
            eviction_epoch: 0,
            rebuild_backoff: None,
            rebuild_cursor: None,
            pass_budget: SPECULATIVE_REBUILD_BUDGET,
            transient_override_ids: HashSet::new(),
            execute_calls: 0,
            pending_priority: false,
            halted: false,
        };
        let head2 = host2.follower.head().clone();
        let make_tx2 = |creator: &str, new_acct: &str| -> Result<PackedTransaction> {
            let creator_name = Name::from_str(creator)?;
            let auth = antelope_chain::Authority {
                threshold: 1,
                keys: vec![antelope_primitives::KeyWeight {
                    key: chain2.key.public_key(),
                    weight: 1,
                }],
                accounts: Vec::new(),
                waits: Vec::new(),
            };
            let mut data = creator_name.to_fc_bytes()?;
            data.extend(Name::from_str(new_acct)?.to_fc_bytes()?);
            data.extend(auth.to_fc_bytes()?);
            data.extend(auth.to_fc_bytes()?);
            let act = antelope_primitives::Action {
                account: Name::from_str("eosio")?,
                name: Name::from_str("newaccount")?,
                authorization: vec![antelope_primitives::PermissionLevel {
                    actor: creator_name,
                    permission: Name::from_str("active")?,
                }],
                data,
            };
            signed_trx(
                chain2.chain_id(),
                &chain2.spec.timing,
                &head2,
                &chain2.key,
                vec![act],
                30,
            )
        };
        let now2 = host2.pool_now_sec();
        let tx_f1 = make_tx2("eosio", "fill1")?;
        let tx_bad = make_tx2("dave", "baddp")?; // missing creator `dave` -> permanent failure
        let tx_bad_id = tx_bad.unpack_transaction()?.id()?;
        let tx_f2 = make_tx2("eosio", "fill2")?;
        let tx_f3 = make_tx2("eosio", "fill3")?;
        let tx_f4 = make_tx2("eosio", "fill4")?;
        let tx_ov5 = make_tx2("eosio", "ovfla")?;
        let tx_ov5_id = tx_ov5.unpack_transaction()?.id()?;
        let tx_ov6 = make_tx2("eosio", "ovflb")?;
        let tx_ov6_id = tx_ov6.unpack_transaction()?.id()?;
        for tx in [tx_f1, tx_bad, tx_f2, tx_f3, tx_f4, tx_ov5, tx_ov6] {
            host2.pool.insert_with_pre_recovered_and_lane(
                tx,
                None,
                SubjectiveBillingLane::Api,
                now2,
            )?;
        }
        assert_eq!(host2.pool.len(), 7);

        rebuild_pending_speculative_block(&mut host2, None)?;
        assert!(!host2.halted);
        assert!(host2.follower.has_speculative_block());
        assert_eq!(host2.follower.state().undo_depth(), 1);
        for ok_name in ["fill1", "fill2", "fill3", "fill4"] {
            assert!(
                host2
                    .follower
                    .state()
                    .get_account(Name::from_str(ok_name)?.as_u64())?
                    .is_some(),
                "{ok_name} must be rebuilt in pending block"
            );
        }
        assert!(
            host2
                .follower
                .state()
                .get_account(Name::from_str("ovfla")?.as_u64())?
                .is_none(),
            "overflow tx5 must not be applied once pending block CPU cap is reached"
        );
        assert!(
            !host2.pool.contains_or_recent(&tx_bad_id),
            "permanent-failing dependent tx_bad MUST be evicted on rebuild"
        );
        assert!(
            host2.pool.contains_or_recent(&tx_ov5_id),
            "transiently overflowing tx5 MUST stay queued in pool (NOT evicted)"
        );
        assert!(
            host2.pool.contains_or_recent(&tx_ov6_id),
            "tx6 queued after transient overflow MUST stay queued in pool (NOT evicted)"
        );
        assert_eq!(
            host2.pool.len(),
            6,
            "6 valid txs stay queued; only tx_bad evicted"
        );

        // 6. Full pending block queues & relays valid new transactions (Fix C): pushing a valid
        //    signed transaction when the pending block is already CPU-full MUST succeed (`Ok`,
        //    `newly_queued == true`, inserted into pool for P2P relay) via rolled-back validation
        //    while leaving the full pending block intact (`undo_depth == 1`).
        let tx_extra = make_tx2("eosio", "extra")?;
        let tx_extra_id = tx_extra.unpack_transaction()?.id()?;
        let (_, extra_queued) =
            handle_push_trx_in_writer_with_options(&mut host2, tx_extra, None, &api_opts)?;
        assert!(
            extra_queued,
            "valid signed tx pushed onto full pending block MUST queue and relay"
        );
        assert!(host2.pool.contains_or_recent(&tx_extra_id));
        assert!(
            host2
                .follower
                .state()
                .get_account(Name::from_str("extra")?.as_u64())?
                .is_none(),
            "overflow tx validated rolled back must NOT squash into full pending block"
        );
        assert!(
            host2
                .follower
                .state()
                .get_account(Name::from_str("fill4")?.as_u64())?
                .is_some(),
            "existing full pending block writes must stay intact"
        );
        assert_eq!(host2.follower.state().undo_depth(), 1);

        // 7. Per-transaction `Transient` deferral at the FIFO head MUST be skipped without
        //    head-of-line blocking later independent candidates in `PendingTrxPool` (Fix B)!
        let (first_id, _, _, _) = host2
            .pool
            .snapshot_candidates_with_ids_pre_recovered_and_lanes(1, now2)
            .0
            .into_iter()
            .next()
            .context("expected first candidate")?;
        host2.transient_override_ids.insert(first_id);
        rebuild_pending_speculative_block(&mut host2, None)?;
        host2.transient_override_ids.clear();
        assert!(
            host2.pool.contains_or_recent(&first_id),
            "transiently deferred FIFO head must NOT be evicted"
        );
        assert!(
            host2
                .follower
                .state()
                .get_account(Name::from_str("fill1")?.as_u64())?
                .is_none(),
            "transiently skipped fill1 was not applied"
        );
        for later_name in ["fill2", "fill3", "fill4", "ovfla"] {
            assert!(
                host2
                    .follower
                    .state()
                    .get_account(Name::from_str(later_name)?.as_u64())?
                    .is_some(),
                "independent FIFO candidate {later_name} after per-tx transient MUST still replay"
            );
        }
        assert_eq!(host2.follower.state().undo_depth(), 1);
    }
    Ok(())
}

/// Unit tests for speculative pending-block rebuild polish covering:
/// 1. State-independent permanent eviction (`PermanentStateIndependent`: past expiration and
///    malformed/invalid classical signature) even when `skipped_transient == true`, while
///    state-dependent permanent failures (including TaPoS, duplicate, and too-far expiration)
///    stay queued.
/// 2. Fair FIFO cursor progression across passes when more than `SPECULATIVE_REBUILD_MAX_CANDIDATES`
///    (64) transactions are queued (both behind 64 transient heads and across 70 valid txs) without
///    starving tail candidates, losing already-rebuilt prefix writes, or re-executing newly pushed txs,
///    plus generation-counter invalidation across direct controller aborts.
/// 3. Exact `ChainError` and HTTP error classification parity between pre-rebuild rejections and
///    normal `exec.rs` rejections (expired, unsigned, malformed signature).
#[test]
fn issue_255_speculative_rebuild_cursor_state_independent_eviction_and_precheck_parity()
-> Result<()> {
    struct LocalLegacyHost {
        follower: LegacyFollower<antelope_state::MdbxBackend>,
        policy: antelope_chain::SpeculativeTrxPolicy,
        spec: antelope_primitives::ChainSpec,
        pool: PendingTrxPool,
        eviction_epoch: u64,
        rebuild_backoff: Option<(u32, u64, usize)>,
        rebuild_cursor: Option<PendingRebuildCursor>,
        pass_budget: Duration,
        pending_priority: bool,
        transient_override_ids: HashSet<Checksum256>,
        execute_calls: usize,
        halted: bool,
    }

    impl SpeculativeTrxHost for LocalLegacyHost {
        fn head_block_num(&self) -> u32 {
            self.follower.head().block_num()
        }
        fn chain_id(&self) -> Checksum256 {
            self.spec.network.chain_id
        }
        fn chain_spec(&self) -> &antelope_primitives::ChainSpec {
            &self.spec
        }
        fn pool_now_sec(&self) -> u32 {
            (self
                .spec
                .timing
                .slot_to_timestamp_us(self.follower.head().timestamp)
                .unwrap_or(0)
                / 1_000_000) as u32
        }
        fn pending_block_time_us(&self) -> Option<i64> {
            let pending_slot =
                BlockSlot::new(self.follower.head().timestamp.as_u32().saturating_add(1));
            self.spec.timing.slot_to_timestamp_us(pending_slot).ok()
        }
        fn trx_pool(&mut self) -> &mut PendingTrxPool {
            &mut self.pool
        }
        fn keeps_speculative_writes(&self) -> bool {
            self.follower.keeps_speculative_writes()
        }
        fn has_speculative_block(&self) -> bool {
            self.follower.has_speculative_block()
        }
        fn speculative_block_generation(&self) -> u64 {
            self.follower.speculative_block_generation()
        }
        fn pending_block_eviction_epoch(&self) -> u64 {
            self.eviction_epoch
        }
        fn set_pending_block_eviction_epoch(&mut self, epoch: u64) {
            self.eviction_epoch = epoch;
        }
        fn rebuild_backoff(&self) -> Option<(u32, u64, usize)> {
            self.rebuild_backoff
        }
        fn set_rebuild_backoff(&mut self, key: Option<(u32, u64, usize)>) {
            self.rebuild_backoff = key;
        }
        fn rebuild_cursor(&self) -> Option<PendingRebuildCursor> {
            self.rebuild_cursor
        }
        fn set_rebuild_cursor(&mut self, cursor: Option<PendingRebuildCursor>) {
            self.rebuild_cursor = cursor;
        }
        fn rebuild_pass_budget(&self) -> Duration {
            self.pass_budget
        }
        fn abort_pending_speculative_block(&mut self) -> std::result::Result<(), ChainError> {
            self.eviction_epoch = self.pool.eviction_epoch();
            self.rebuild_backoff = None;
            self.rebuild_cursor = None;
            self.follower
                .abort_pending_speculative_block()
                .map_err(|e| ChainError::LocalFault {
                    block_num: self.head_block_num(),
                    component: "legacy_speculative_pending_block".to_owned(),
                    reason: e.to_string(),
                })
        }
        fn has_pending_writer_command(&self) -> bool {
            self.pending_priority
        }
        fn trx_time_limit_us(&self, read_only: bool) -> u64 {
            if read_only {
                self.policy.read_only_max_transaction_time_us()
            } else {
                self.policy.max_transaction_time_us()
            }
        }
        fn execute_speculative_classified(
            &mut self,
            packed_trx: &PackedTransaction,
            pre_recovered: Option<&antelope_chain::PreRecoveredTx>,
            opts: &antelope_chain::SpeculativeTrxOptions,
        ) -> std::result::Result<TransactionTrace, antelope_chain::SpeculativeExecError> {
            self.execute_calls += 1;
            if !self.transient_override_ids.is_empty()
                && let Ok(trx) = packed_trx.unpack_transaction()
                && let Ok(id) = trx.id()
                && self.transient_override_ids.contains(&id)
            {
                return Err(antelope_chain::SpeculativeExecError::Transient(
                    ChainError::TxCpuUsageExceeded {
                        block_num: self.head_block_num(),
                        reason: "injected transient deferral".into(),
                    },
                ));
            }
            self.follower.push_transaction_speculative_classified(
                &mut self.policy,
                packed_trx,
                pre_recovered,
                opts,
            )
        }
        fn halt_on_local_fault(&mut self, _error: &ChainError) {
            self.halted = true;
        }
    }

    let open_host = || -> Result<(tempfile::TempDir, OwnChain, LocalLegacyHost)> {
        let tmp = tempfile::tempdir()?;
        let mut chain = OwnChain::new()?;
        let mut state = ChainState::open_mdbx(
            tmp.path().join("state"),
            Default::default(),
            antelope_state::ReversibleLimits::default(),
        )?;
        let genesis = resolve_legacy_spring_genesis(&chain.genesis_json, &chain.spec, None)?;
        crate::genesis::seed_legacy_genesis_chain_state(&mut state, &chain.spec, &genesis)?;
        let replay = antelope_chain::legacy_dpos::LegacyReplayState::from_genesis(
            chain.spec.clone(),
            genesis.header.timestamp,
            chain.key.public_key(),
        )?;
        let mut executor = antelope_chain::exec::LegacyBlockExecutor::new(
            ExecutionTier::Wasmi,
            &antelope_wasm_frontend::WasmConfig::SPRING_DEFAULT,
            None,
        )?;
        let block2 = chain.block_with_receipts(1, &[], &[])?;
        let _ = replay.apply_block(&mut state, &mut executor, &block2)?;
        state.commit_irreversible_with_sync(block2.block_num(), true)?;
        let forks = ForkDbStore::open(tmp.path().join("fork_db.dat"))?;
        let mut log = BlockLog::open(tmp.path().join("blocks"))?;
        let mut follower = LegacyFollower::open(
            state,
            chain.spec.clone(),
            ExecutionTier::Wasmi,
            None,
            forks,
            &mut log,
            &mut |_, _, _| Ok(()),
        )?;
        follower.set_keep_speculative_writes(true)?;
        let host = LocalLegacyHost {
            follower,
            policy: antelope_chain::SpeculativeTrxPolicy::default(),
            spec: chain.spec.clone(),
            pool: PendingTrxPool::default(),
            eviction_epoch: 0,
            rebuild_backoff: None,
            rebuild_cursor: None,
            pass_budget: Duration::from_secs(5),
            pending_priority: false,
            transient_override_ids: HashSet::new(),
            execute_calls: 0,
            halted: false,
        };
        Ok((tmp, chain, host))
    };

    let make_newaccount = |chain: &OwnChain,
                           head: &BlockHeader,
                           creator: &str,
                           new_acct: &str,
                           exp_offset: i64|
     -> Result<PackedTransaction> {
        let creator_name = Name::from_str(creator)?;
        let auth = antelope_chain::Authority {
            threshold: 1,
            keys: vec![antelope_primitives::KeyWeight {
                key: chain.key.public_key(),
                weight: 1,
            }],
            accounts: Vec::new(),
            waits: Vec::new(),
        };
        let mut data = creator_name.to_fc_bytes()?;
        data.extend(Name::from_str(new_acct)?.to_fc_bytes()?);
        data.extend(auth.to_fc_bytes()?);
        data.extend(auth.to_fc_bytes()?);
        let act = antelope_primitives::Action {
            account: Name::from_str("eosio")?,
            name: Name::from_str("newaccount")?,
            authorization: vec![antelope_primitives::PermissionLevel {
                actor: creator_name,
                permission: Name::from_str("active")?,
            }],
            data,
        };
        signed_trx(
            chain.chain_id(),
            &chain.spec.timing,
            head,
            &chain.key,
            vec![act],
            exp_offset,
        )
    };

    // Account name generator for up to 100 distinct valid Antelope account names (`a`..`z`, `1`..`5`).
    let indexed_acct = |prefix: &str, idx: usize| -> String {
        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz12345";
        let hi = CHARS[(idx / CHARS.len()) % CHARS.len()] as char;
        let lo = CHARS[idx % CHARS.len()] as char;
        format!("{prefix}{hi}{lo}")
    };

    let api_opts = antelope_chain::SpeculativeTrxOptions::default();

    // ------------------------------------------------------------------------
    // 1. State-independent permanent failures ARE evicted even after a transient skip,
    //    while state-dependent permanent failures remain queued.
    // ------------------------------------------------------------------------
    {
        let (_tmp, chain, mut host) = open_host()?;
        let head = host.follower.head().clone();
        let now = host.pool_now_sec();

        let tx_trans = make_newaccount(&chain, &head, "eosio", "transa", 30)?;
        let tx_trans_id = tx_trans.unpack_transaction()?.id()?;
        let tx_dep_state = make_newaccount(&chain, &head, "transa", "tdepa", 30)?;
        let tx_dep_state_id = tx_dep_state.unpack_transaction()?.id()?;

        let mut tx_bad_sig = make_newaccount(&chain, &head, "eosio", "bdsiga", 30)?;
        tx_bad_sig.signatures = vec![antelope_primitives::WireSignature::K1([0x00; 65])];
        let tx_bad_sig_id = tx_bad_sig.unpack_transaction()?.id()?;

        // Build a transaction with a mismatched TaPoS ref_block_prefix.
        let tx_good_tpl = make_newaccount(&chain, &head, "eosio", "btapos", 30)?;
        let mut bad_tapos_trx = tx_good_tpl.unpack_transaction()?;
        bad_tapos_trx.header.ref_block_prefix ^= 0xffff_ffff;
        let bad_tapos_digest = bad_tapos_trx.sig_digest(&chain.chain_id(), &[])?;
        let bad_tapos_sig = chain.key.sign_digest(&bad_tapos_digest)?;
        let tx_bad_tapos = PackedTransaction::from_signed_transaction(
            &antelope_primitives::SignedTransaction {
                transaction: bad_tapos_trx,
                signatures: vec![bad_tapos_sig],
                context_free_data: Vec::new(),
            },
            antelope_primitives::CompressionType::None,
        )?;
        let tx_bad_tapos_id = tx_bad_tapos.unpack_transaction()?.id()?;

        let tx_valid = make_newaccount(&chain, &head, "eosio", "okafta", 30)?;
        let tx_valid_id = tx_valid.unpack_transaction()?.id()?;

        // Expiration too far in the future depends on head time / chain lifetime config, so it
        // must classify as state-dependent `Permanent` (NOT evicted after a transient skip).
        let tx_too_far = make_newaccount(&chain, &head, "eosio", "toofar", 100_000)?;
        let tx_too_far_id = tx_too_far.unpack_transaction()?.id()?;

        // Verify error classification directly:
        // - past expiration -> PermanentStateIndependent
        // - too-far expiration & TaPoS -> state-dependent Permanent (NOT PermanentStateIndependent)
        let tx_expired = make_newaccount(&chain, &head, "eosio", "expira", -10)?;
        let exp_err = host
            .execute_speculative_classified(&tx_expired, None, &api_opts)
            .expect_err("expired tx must fail");
        assert!(
            exp_err.is_state_independent_permanent(),
            "past-expired tx must classify as PermanentStateIndependent, got {exp_err:?}"
        );
        let too_far_err = host
            .execute_speculative_classified(&tx_too_far, None, &api_opts)
            .expect_err("too-far expiration tx must fail");
        assert!(
            too_far_err.is_permanent() && !too_far_err.is_state_independent_permanent(),
            "too-far expiration must classify as state-dependent Permanent, got {too_far_err:?}"
        );
        let tapos_err = host
            .execute_speculative_classified(&tx_bad_tapos, None, &api_opts)
            .expect_err("bad TaPoS tx must fail");
        assert!(
            tapos_err.is_permanent() && !tapos_err.is_state_independent_permanent(),
            "invalid TaPoS must classify as state-dependent Permanent, got {tapos_err:?}"
        );

        for tx in [
            tx_trans,
            tx_dep_state,
            tx_bad_sig,
            tx_bad_tapos,
            tx_too_far,
            tx_valid.clone(),
        ] {
            host.pool.insert_with_pre_recovered_and_lane(
                tx,
                None,
                SubjectiveBillingLane::Api,
                now,
            )?;
        }
        host.transient_override_ids.insert(tx_trans_id);
        rebuild_pending_speculative_block(&mut host, None)?;
        host.transient_override_ids.clear();

        // Duplicate transaction depends on pending-block state -> state-dependent Permanent.
        let dup_err = host
            .execute_speculative_classified(&tx_valid, None, &api_opts)
            .expect_err("duplicate tx must fail");
        assert!(
            dup_err.is_permanent() && !dup_err.is_state_independent_permanent(),
            "duplicate tx must classify as state-dependent Permanent, got {dup_err:?}"
        );

        assert!(
            host.pool.contains_or_recent(&tx_trans_id),
            "transiently skipped candidate must remain queued"
        );
        assert!(
            host.pool.contains_or_recent(&tx_dep_state_id),
            "state-dependent failure after transient skip must remain queued"
        );
        assert!(
            !host.pool.contains_or_recent(&tx_bad_sig_id),
            "bad-signature permanent failure MUST be evicted even when skipped_transient == true"
        );
        assert!(
            host.pool.contains_or_recent(&tx_bad_tapos_id),
            "invalid-TaPoS failure is branch-dependent and MUST stay queued when skipped_transient == true"
        );
        assert!(
            host.pool.contains_or_recent(&tx_too_far_id),
            "too-far-expiration failure is head-time-dependent and MUST stay queued when skipped_transient == true"
        );
        assert!(
            host.pool.contains_or_recent(&tx_valid_id),
            "valid independent candidate must stay queued"
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("okafta")?.as_u64())?
                .is_some(),
            "valid independent candidate after transient skip must be applied"
        );
        assert_eq!(host.follower.state().undo_depth(), 1);
    }

    // ------------------------------------------------------------------------
    // 2. Fair FIFO cursor progression beyond SPECULATIVE_REBUILD_MAX_CANDIDATES (64):
    //    (a) 64 transient heads followed by 6 valid tail candidates -> Pass 1 advances cursor to
    //        64 without arming backoff; Pass 2 replays 65..=70 without re-running 1..=64!
    //    (b) 70 valid candidates -> Pass 1 applies 1..=64; pushing a new tx triggers Pass 2
    //        which appends 65..=70 on top of 1..=64 without aborting the prefix or replaying
    //        the newly pushed tx.
    // ------------------------------------------------------------------------
    {
        let (_tmp, chain, mut host) = open_host()?;
        let head = host.follower.head().clone();
        let now = host.pool_now_sec();

        let total_transient = SPECULATIVE_REBUILD_MAX_CANDIDATES;
        let tail_valid = 6usize;
        for i in 0..total_transient {
            let tx = make_newaccount(&chain, &head, "eosio", &indexed_acct("trhd", i), 30)?;
            let id = tx.unpack_transaction()?.id()?;
            host.transient_override_ids.insert(id);
            host.pool.insert_with_pre_recovered_and_lane(
                tx,
                None,
                SubjectiveBillingLane::Api,
                now,
            )?;
        }
        for i in 0..tail_valid {
            let tx = make_newaccount(&chain, &head, "eosio", &indexed_acct("fair", i), 30)?;
            host.pool.insert_with_pre_recovered_and_lane(
                tx,
                None,
                SubjectiveBillingLane::Api,
                now,
            )?;
        }

        let calls_before_p1 = host.execute_calls;
        rebuild_pending_speculative_block(&mut host, None)?;
        assert_eq!(
            host.execute_calls - calls_before_p1,
            SPECULATIVE_REBUILD_MAX_CANDIDATES,
            "pass 1 must inspect exactly one bounded 64-candidate slice"
        );
        assert!(
            host.rebuild_cursor.is_some(),
            "pass 1 must save continuation cursor when candidates remain beyond 64"
        );
        assert!(
            host.rebuild_backoff.is_none(),
            "pass 1 advancing cursor with remaining tail must NOT arm zero-progress backoff"
        );

        // Push a dependent tx on `fairaa` (the first tail candidate at index 64!):
        // Pass 2 resumes at cursor 64, replays only the 6 tail candidates, and then executes the push!
        let calls_before_p2 = host.execute_calls;
        let tx_dep_tail = make_newaccount(&chain, &head, &indexed_acct("fair", 0), "taildp", 30)?;
        let (_, queued) =
            handle_push_trx_in_writer_with_options(&mut host, tx_dep_tail, None, &api_opts)?;
        assert!(queued, "dependent of tail candidate #65 must succeed");
        assert_eq!(
            host.execute_calls - calls_before_p2,
            tail_valid + 1,
            "pass 2 must only replay the 6 remaining tail candidates + 1 pushed tx (not re-run 1..=64)"
        );
        assert!(
            host.rebuild_cursor.is_none(),
            "cursor must clear once tail is exhausted"
        );
        for i in 0..tail_valid {
            let name = indexed_acct("fair", i);
            assert!(
                host.follower
                    .state()
                    .get_account(Name::from_str(&name)?.as_u64())?
                    .is_some(),
                "tail candidate {name} beyond 64 must be applied"
            );
        }
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("taildp")?.as_u64())?
                .is_some()
        );
    }

    {
        let (_tmp, chain, mut host) = open_host()?;
        let head = host.follower.head().clone();
        let now = host.pool_now_sec();
        let total = SPECULATIVE_REBUILD_MAX_CANDIDATES + 6;
        for i in 0..total {
            let tx = make_newaccount(&chain, &head, "eosio", &indexed_acct("allv", i), 30)?;
            host.pool.insert_with_pre_recovered_and_lane(
                tx,
                None,
                SubjectiveBillingLane::Api,
                now,
            )?;
        }
        rebuild_pending_speculative_block(&mut host, None)?;
        assert!(host.rebuild_cursor.is_some());
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str(&indexed_acct("allv", 0))?.as_u64())?
                .is_some(),
            "first candidate applied in pass 1"
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str(&indexed_acct("allv", total - 1))?.as_u64())?
                .is_none(),
            "70th candidate deferred to pass 2"
        );

        let tx_after = make_newaccount(
            &chain,
            &head,
            &indexed_acct("allv", total - 1),
            "depall",
            30,
        )?;
        let (_, queued) =
            handle_push_trx_in_writer_with_options(&mut host, tx_after, None, &api_opts)?;
        assert!(queued);
        assert!(host.rebuild_cursor.is_none());
        // Both pass-1 prefix (index 0) and pass-2 tail (index 69) + pushed dependent MUST exist!
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str(&indexed_acct("allv", 0))?.as_u64())?
                .is_some(),
            "pass 2 must preserve pass 1 prefix writes"
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str(&indexed_acct("allv", total - 1))?.as_u64())?
                .is_some(),
            "pass 2 must append remaining tail candidates"
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("depall")?.as_u64())?
                .is_some()
        );
        assert_eq!(host.follower.state().undo_depth(), 1);
    }

    // ------------------------------------------------------------------------
    // 2c. Direct controller abort invalidates a saved `PendingRebuildCursor` via
    //     `speculative_block_generation`: cursor saved -> direct controller abort ->
    //     two pushes -> NO false eviction of tail dependents and the prefix IS replayed!
    // ------------------------------------------------------------------------
    {
        let (_tmp, chain, mut host) = open_host()?;
        let head = host.follower.head().clone();
        let now = host.pool_now_sec();
        let prefix_count = SPECULATIVE_REBUILD_MAX_CANDIDATES;
        for i in 0..prefix_count {
            let tx = make_newaccount(&chain, &head, "eosio", &indexed_acct("pref", i), 30)?;
            host.pool.insert_with_pre_recovered_and_lane(
                tx,
                None,
                SubjectiveBillingLane::Api,
                now,
            )?;
        }
        // Queue a tail transaction beyond index 64 that DEPENDS on `prefaa` (index 0!).
        let tx_tail_dep = make_newaccount(&chain, &head, &indexed_acct("pref", 0), "tailok", 30)?;
        let tx_tail_dep_id = tx_tail_dep.unpack_transaction()?.id()?;
        host.pool.insert_with_pre_recovered_and_lane(
            tx_tail_dep,
            None,
            SubjectiveBillingLane::Api,
            now,
        )?;

        // Pass 1 replays 1..=64 and saves `PendingRebuildCursor` pinned to generation G1.
        rebuild_pending_speculative_block(&mut host, None)?;
        let saved_cursor = host
            .rebuild_cursor
            .expect("pass 1 must save continuation cursor");
        let gen_after_p1 = host.speculative_block_generation();
        assert_eq!(saved_cursor.pending_generation, gen_after_p1);

        // Simulate a direct controller abort (bypassing `SpeculativeTrxHost::abort_pending_speculative_block`),
        // then simulate a 1st push opening a fresh pending block directly on the controller so
        // `has_speculative_block() == true` again WITHOUT the prefix `1..=64`!
        host.follower.abort_pending_speculative_block()?;
        assert_ne!(host.speculative_block_generation(), gen_after_p1);
        let tx_direct_open = make_newaccount(&chain, &head, "eosio", "diropn", 30)?;
        host.follower
            .push_transaction_speculative_classified(
                &mut host.policy,
                &tx_direct_open,
                None,
                &api_opts,
            )
            .map_err(antelope_chain::SpeculativeExecError::into_chain_error)?;
        assert!(host.follower.has_speculative_block());
        assert_ne!(host.speculative_block_generation(), gen_after_p1);
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str(&indexed_acct("pref", 0))?.as_u64())?
                .is_none(),
            "fresh pending block after direct abort does not have prefix yet"
        );

        // Now push two normal transactions through `handle_push_trx_in_writer_with_options`:
        // - Push 1 detects `pending_generation` mismatch, aborts the prefix-less pending block,
        //   and replays the prefix `1..=64` (NO stale cursor skip!).
        // - Push 2 continues from `64` and replays `tx_tail_dep` on top of rebuilt `prefaa`!
        let tx_push_1 = make_newaccount(&chain, &head, "eosio", "push1a", 30)?;
        let (_, q1) =
            handle_push_trx_in_writer_with_options(&mut host, tx_push_1, None, &api_opts)?;
        assert!(q1);
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str(&indexed_acct("pref", 0))?.as_u64())?
                .is_some(),
            "push 1 after direct abort must replay prefix prefaa instead of skipping via stale cursor"
        );
        assert!(
            host.pool.contains_or_recent(&tx_tail_dep_id),
            "tail dependent must NOT be falsely evicted"
        );

        let tx_push_2 = make_newaccount(&chain, &head, "tailok", "push2a", 30)?;
        let (_, q2) =
            handle_push_trx_in_writer_with_options(&mut host, tx_push_2, None, &api_opts)?;
        assert!(
            q2,
            "push 2 depending on rebuilt tail dependent must succeed"
        );
        assert!(host.rebuild_cursor.is_none());
        assert!(
            host.pool.contains_or_recent(&tx_tail_dep_id),
            "tail dependent must remain queued and applied"
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("tailok")?.as_u64())?
                .is_some()
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("push2a")?.as_u64())?
                .is_some()
        );
        assert_eq!(host.follower.state().undo_depth(), 1);
    }

    // ------------------------------------------------------------------------
    // 3. Pre-rebuild vs exec.rs rejection parity (expired, unsigned, malformed signature).
    // ------------------------------------------------------------------------
    {
        let (_tmp, chain, mut host) = open_host()?;
        let head = host.follower.head().clone();
        let now = host.pool_now_sec();

        // Seed 1 pending tx in pool without opening pending block -> `needs_rebuild == true`.
        let tx_seed = make_newaccount(&chain, &head, "eosio", "seedaa", 30)?;
        host.pool.insert_with_pre_recovered_and_lane(
            tx_seed,
            None,
            SubjectiveBillingLane::Api,
            now,
        )?;
        assert!(!host.follower.has_speculative_block());

        let tx_expired = make_newaccount(&chain, &head, "eosio", "preexp", -10)?;
        let mut tx_unsigned = make_newaccount(&chain, &head, "eosio", "preuns", 30)?;
        tx_unsigned.signatures.clear();
        let mut tx_bad_sig = make_newaccount(&chain, &head, "eosio", "prebad", 30)?;
        tx_bad_sig.signatures = vec![antelope_primitives::WireSignature::K1([0x00; 65])];

        let calls_before = host.execute_calls;
        let err_exp_pre =
            handle_push_trx_in_writer_with_options(&mut host, tx_expired.clone(), None, &api_opts)
                .expect_err("expired must fail pre-rebuild");
        let err_uns_pre =
            handle_push_trx_in_writer_with_options(&mut host, tx_unsigned.clone(), None, &api_opts)
                .expect_err("unsigned must fail pre-rebuild");
        let err_sig_pre =
            handle_push_trx_in_writer_with_options(&mut host, tx_bad_sig.clone(), None, &api_opts)
                .expect_err("bad sig must fail pre-rebuild");
        assert_eq!(
            host.execute_calls, calls_before,
            "all 3 pre-rebuild rejections must execute 0 rebuild or tx runs"
        );
        assert!(!host.follower.has_speculative_block());

        // Now run rebuild so pending block IS open (`needs_rebuild == false` at same head!).
        rebuild_pending_speculative_block(&mut host, None)?;
        assert!(host.follower.has_speculative_block());
        assert!(host.rebuild_cursor.is_none());

        let err_exp_exec =
            handle_push_trx_in_writer_with_options(&mut host, tx_expired, None, &api_opts)
                .expect_err("expired must fail in exec");
        let err_uns_exec =
            handle_push_trx_in_writer_with_options(&mut host, tx_unsigned, None, &api_opts)
                .expect_err("unsigned must fail in exec");
        let err_sig_exec =
            handle_push_trx_in_writer_with_options(&mut host, tx_bad_sig, None, &api_opts)
                .expect_err("bad sig must fail in exec");

        assert_eq!(
            err_exp_pre, err_exp_exec,
            "expired pre-rebuild error must match exec.rs identically"
        );
        assert_eq!(
            err_uns_pre, err_uns_exec,
            "unsigned pre-rebuild error must match exec.rs identically"
        );
        assert_eq!(
            err_sig_pre, err_sig_exec,
            "bad-signature pre-rebuild error must match exec.rs identically"
        );
    }

    // ------------------------------------------------------------------------
    // 4. Incomplete rebuild (cursor outstanding or priority-command yield at entry)
    //    must execute newly pushed txs rolled back so they never overtake un-replayed
    //    older FIFO candidates or open an inconsistent partial pending block.
    // ------------------------------------------------------------------------
    {
        // 4a. Cursor outstanding: conflicting newer push must NOT overtake older queued tx
        //     or cause false Permanent eviction when the cursor resumes.
        let (_tmp, chain, mut host) = open_host()?;
        let head = host.follower.head().clone();
        let now = host.pool_now_sec();
        let tx_p1 = make_newaccount(&chain, &head, "eosio", "ovta", 30)?;
        let tx_p2 = make_newaccount(&chain, &head, "eosio", "ovtb", 30)?;
        let tx_conflict_old = make_newaccount(&chain, &head, "eosio", "clash", 30)?;
        let old_id = tx_conflict_old.unpack_transaction()?.id()?;
        let tx_conflict_new = make_newaccount(&chain, &head, "eosio", "clash", 45)?;
        let new_id = tx_conflict_new.unpack_transaction()?.id()?;
        assert_ne!(old_id, new_id);

        for tx in [tx_p1, tx_p2, tx_conflict_old] {
            host.pool.insert_with_pre_recovered_and_lane(
                tx,
                None,
                SubjectiveBillingLane::Api,
                now,
            )?;
        }

        host.pass_budget = Duration::from_nanos(1);
        rebuild_pending_speculative_block(&mut host, None)?;
        assert!(host.rebuild_cursor.is_some());

        // Pushing `tx_conflict_new` advances the 1ns pass to `ovtb` while leaving `clash`
        // (older) un-replayed; `tx_conflict_new` must run rolled back and queue at the tail.
        let (_, queued_new) =
            handle_push_trx_in_writer_with_options(&mut host, tx_conflict_new, None, &api_opts)?;
        assert!(queued_new);
        assert!(
            host.rebuild_cursor.is_some(),
            "cursor must remain active before un-replayed tx_conflict_old"
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("clash")?.as_u64())?
                .is_none(),
            "conflicting newer push must not overtake un-replayed older FIFO candidate"
        );

        // Restore budget and trigger final pass: older `tx_conflict_old` runs first, wins in
        // strict FIFO order (NOT evicted), and newer `tx_conflict_new` is evicted instead.
        host.pass_budget = Duration::from_secs(5);
        let tx_tail = make_newaccount(&chain, &head, "eosio", "ovtc", 30)?;
        let (_, queued_tail) =
            handle_push_trx_in_writer_with_options(&mut host, tx_tail, None, &api_opts)?;
        assert!(queued_tail);
        assert!(host.rebuild_cursor.is_none());

        let (remaining, _, _, _) = host.pool.snapshot_rebuild_candidates(0, None, 64, now);
        let remaining_ids: Vec<Checksum256> = remaining.iter().map(|c| c.trx_id).collect();
        assert!(
            remaining_ids.contains(&old_id),
            "older conflicting tx must win in FIFO order and NOT be evicted"
        );
        assert!(
            !remaining_ids.contains(&new_id),
            "newer conflicting tx must lose in FIFO order and be evicted"
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("clash")?.as_u64())?
                .is_some()
        );
        assert!(
            host.follower
                .state()
                .get_account(Name::from_str("ovtc")?.as_u64())?
                .is_some()
        );
        assert_eq!(host.follower.state().undo_depth(), 1);
    }

    {
        // 4b. Priority-command yield at entry: triggering push must run rolled back and must
        //     NOT open an inconsistent partial pending block missing older queued candidates.
        let (_tmp, chain, mut host) = open_host()?;
        let head = host.follower.head().clone();
        let now = host.pool_now_sec();
        let tx_old = make_newaccount(&chain, &head, "eosio", "prioold", 30)?;
        host.pool.insert_with_pre_recovered_and_lane(
            tx_old,
            None,
            SubjectiveBillingLane::Api,
            now,
        )?;
        assert!(!host.follower.has_speculative_block());

        host.pending_priority = true;
        let tx_new = make_newaccount(&chain, &head, "eosio", "prionew", 30)?;
        let (_, queued_new) =
            handle_push_trx_in_writer_with_options(&mut host, tx_new, None, &api_opts)?;
        assert!(queued_new);
        assert!(
            !host.follower.has_speculative_block(),
            "priority-command yield at entry must not open a partial pending block holding only the new push"
        );
        assert_eq!(host.follower.state().undo_depth(), 0);

        host.pending_priority = false;
        host.rebuild_backoff = None;
        let tx_dep = make_newaccount(&chain, &head, "prioold", "priodp", 30)?;
        let (_, queued_dep) =
            handle_push_trx_in_writer_with_options(&mut host, tx_dep, None, &api_opts)?;
        assert!(queued_dep);
        assert!(host.follower.has_speculative_block());
        assert_eq!(host.follower.state().undo_depth(), 1);
        for acct in ["prioold", "prionew", "priodp"] {
            assert!(
                host.follower
                    .state()
                    .get_account(Name::from_str(acct)?.as_u64())?
                    .is_some(),
                "{acct} must exist after FIFO rebuild completes"
            );
        }
    }

    Ok(())
}

/// End-to-end `LegacyWriter` transaction retry coverage:
/// 1. Slow-LIB path: tx included in a reversible legacy block does NOT emit `3040005`
///    `expired_tx_exception` when wall clock advances past `expiration + 30s`, and resolves
///    `202` with the in-block trace once LIB catches up.
/// 2. P2P re-broadcast: an unseen tracked tx is re-broadcast over P2P after `retry_interval`
///    on accepted canonical blocks and increments `antelope_trx_retry_rebroadcasts_total`.
/// 3. Fork-rollback hook: rolling back the block that included a `retry_trx_num_blocks = 2`
///    tx clears `included_block_num` + `included_at` so the old fork height never acks, and
///    re-inclusion on the new canonical branch resolves `202` with the new block height.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_writer_send_transaction2_retry_trx_slow_lib_fork_rollback_and_rebroadcast()
-> Result<()> {
    let tmp = tempfile::tempdir()?;
    let mut chain = OwnChain::new()?;
    let timing = chain.spec.timing;
    let initial_us = timing.slot_to_timestamp_us(chain.parent.timestamp)?;
    let clock_us = Arc::new(std::sync::atomic::AtomicI64::new(initial_us));
    let clock_reader = Arc::clone(&clock_us);
    let wall_clock: WallClock =
        Arc::new(move || clock_reader.load(std::sync::atomic::Ordering::SeqCst));

    let retry_cfg = crate::trx_retry::TrxRetryConfig {
        max_storage_bytes: 64 * 1024 * 1024,
        retry_interval: Duration::from_millis(40),
        max_expiration: Duration::from_secs(120),
        max_tracked_transactions: 16,
        max_waiters_per_ip: 16,
        wall_clock_expiry_grace: Duration::from_secs(2),
        included_stall_timeout: Duration::from_secs(300),
    };

    let node = chain
        .start_node_with(tmp.path(), |cfg, producer_cfg, _| {
            cfg.monitor_listen = Some("127.0.0.1:0".parse().unwrap());
            producer_cfg.wall_clock = wall_clock;
            producer_cfg.trx_retry = retry_cfg;
        })
        .await?;
    chain.advance(&[&node], 4).await?;
    assert!(node.writer.savanna_head().is_none(), "still legacy DPoS");

    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let monitor_addr = node.monitor_local_addr().unwrap();
    let client = reqwest::Client::new();
    let (mut peer, _) = connect_peer(node.p2p_local_addr().unwrap(), chain.chain_id(), 0x77).await;

    let compute_header = |client: &reqwest::Client, base: &str, trx: &PackedTransaction| {
        let client = client.clone();
        let base = base.to_owned();
        let body_json = packed_json(trx);
        async move {
            let (st, body) = post_chain_api(
                &client,
                &base,
                "compute_transaction",
                serde_json::json!({ "transaction": body_json? }),
            )
            .await?;
            anyhow::ensure!(st == 200, "compute_transaction failed ({st}): {body}");
            let receipt = &body["processed"]["receipt"];
            Ok::<antelope_primitives::TransactionReceiptHeader, anyhow::Error>(
                antelope_primitives::TransactionReceiptHeader {
                    status: antelope_primitives::TransactionStatus::Executed,
                    cpu_usage_us: u32::try_from(receipt["cpu_usage_us"].as_u64().context("cpu")?)?,
                    net_usage_words: antelope_primitives::VarUint32(u32::try_from(
                        receipt["net_usage_words"].as_u64().context("net")?,
                    )?),
                },
            )
        }
    };

    // ------------------------------------------------------------------------
    // 1. Slow-LIB LegacyWriter path: included tx must NOT emit 3040005 past expiration + 30s.
    // ------------------------------------------------------------------------
    let head_us = timing.slot_to_timestamp_us(chain.parent.timestamp)?;
    clock_us.store(head_us, std::sync::atomic::Ordering::SeqCst);

    let tx_lib = chain.trx(&["rliba"])?;
    let header_lib = compute_header(&client, &base, &tx_lib).await?;
    let c_lib = client.clone();
    let b_lib = base.clone();
    let payload_lib = serde_json::json!({
        "retry_trx": true,
        "transaction": packed_json(&tx_lib)?,
    });
    let req_lib = tokio::spawn(async move {
        post_chain_api(&c_lib, &b_lib, "send_transaction2", payload_lib).await
    });
    assert_eq!(
        next_relayed_trx(&mut peer, FAKE_IO).await,
        Some(tx_lib.to_fc_bytes()?.len()),
        "initial P2P broadcast of tx_lib"
    );

    // Include tx_lib in reversible legacy block B (LIB < B).
    let blk_lib = chain.block_with(1, &[(&tx_lib, header_lib)])?;
    let blk_lib_num = blk_lib.block_num();
    node.apply_raw_block(blk_lib.to_fc_bytes()?).await?;
    assert!(
        node.head_state().await?.last_irreversible_block_num < blk_lib_num,
        "block {blk_lib_num} must still be reversible"
    );

    // Advance wall clock by +90s (far past 30s expiration + 30s default grace) and let sweep run.
    clock_us.store(head_us + 90_000_000, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        !req_lib.is_finished(),
        "already-included tx must NOT expire with 3040005 while waiting on slow Legacy LIB"
    );

    // Advance empty legacy blocks until LIB reaches blk_lib_num -> resolves 202!
    let mut steps = 0u32;
    while node.head_state().await?.last_irreversible_block_num < blk_lib_num {
        assert!(steps < 10, "Legacy LIB did not reach {blk_lib_num}");
        chain.advance(&[&node], 1).await?;
        steps += 1;
    }
    let (st_lib, body_lib) = tokio::time::timeout(Duration::from_secs(5), req_lib)
        .await
        .context("tx_lib waiter timed out")???;
    assert_eq!(st_lib, 202, "{body_lib}");
    assert_eq!(
        body_lib["processed"]["block_num"].as_u64(),
        Some(u64::from(blk_lib_num)),
        "{body_lib}"
    );

    // ------------------------------------------------------------------------
    // 2. Unseen tx re-broadcast reaches P2P gossip after retry_interval.
    // ------------------------------------------------------------------------
    let head_us = timing.slot_to_timestamp_us(chain.parent.timestamp)?;
    clock_us.store(head_us, std::sync::atomic::Ordering::SeqCst);

    let tx_reb = chain.trx(&["rrebc"])?;
    let raw_reb_len = tx_reb.to_fc_bytes()?.len();
    let header_reb = compute_header(&client, &base, &tx_reb).await?;
    let c_reb = client.clone();
    let b_reb = base.clone();
    let payload_reb = serde_json::json!({
        "retry_trx": true,
        "retry_trx_num_blocks": 0,
        "transaction": packed_json(&tx_reb)?,
    });
    let req_reb = tokio::spawn(async move {
        post_chain_api(&c_reb, &b_reb, "send_transaction2", payload_reb).await
    });
    assert_eq!(
        next_relayed_trx(&mut peer, FAKE_IO).await,
        Some(raw_reb_len),
        "initial broadcast of tx_reb"
    );

    // Wait past retry_interval (40ms) and apply an empty block -> triggers P2P re-broadcast!
    tokio::time::sleep(Duration::from_millis(60)).await;
    chain.advance(&[&node], 1).await?;
    assert_eq!(
        next_relayed_trx(&mut peer, FAKE_IO).await,
        Some(raw_reb_len),
        "re-broadcast of unseen tx_reb must reach P2P gossip"
    );

    // Include tx_reb so it resolves 202 cleanly.
    let blk_reb = chain.block_with(1, &[(&tx_reb, header_reb)])?;
    let blk_reb_num = blk_reb.block_num();
    node.apply_raw_block(blk_reb.to_fc_bytes()?).await?;
    let (st_reb, body_reb) = tokio::time::timeout(Duration::from_secs(5), req_reb)
        .await
        .context("tx_reb waiter timed out")???;
    assert_eq!(st_reb, 202, "{body_reb}");
    assert_eq!(
        body_reb["processed"]["block_num"].as_u64(),
        Some(u64::from(blk_reb_num)),
        "{body_reb}"
    );

    // ------------------------------------------------------------------------
    // 3. Fork-rollback clears included_block_num + included_at in LegacyWriter.
    // ------------------------------------------------------------------------
    let head_us = timing.slot_to_timestamp_us(chain.parent.timestamp)?;
    clock_us.store(head_us, std::sync::atomic::Ordering::SeqCst);

    let tx_fork = chain.trx(&["rfrkb"])?;
    let header_fork = compute_header(&client, &base, &tx_fork).await?;
    let c_fork = client.clone();
    let b_fork = base.clone();
    let payload_fork = serde_json::json!({
        "retry_trx": true,
        "retry_trx_num_blocks": 2,
        "transaction": packed_json(&tx_fork)?,
    });
    let req_fork = tokio::spawn(async move {
        post_chain_api(&c_fork, &b_fork, "send_transaction2", payload_fork).await
    });
    assert_eq!(
        next_relayed_trx(&mut peer, FAKE_IO).await,
        Some(tx_fork.to_fc_bytes()?.len()),
        "initial broadcast of tx_fork"
    );

    // Fork BEFORE applying old branch block containing tx_fork.
    let mut alt = chain.fork()?;
    let blk_old = chain.block_with(1, &[(&tx_fork, header_fork)])?;
    let blk_old_num = blk_old.block_num();
    node.apply_raw_block(blk_old.to_fc_bytes()?).await?;
    assert_eq!(node.head_state().await?.block_num, blk_old_num);

    // Grow alt branch to height blk_old_num + 2 (empty blocks): triggers fork switch rollback!
    let alt_1 = alt.block_with(2, &[])?;
    node.apply_raw_block(alt_1.to_fc_bytes()?).await?;
    let alt_2 = alt.block()?;
    node.apply_raw_block(alt_2.to_fc_bytes()?).await?;
    let alt_3 = alt.block()?;
    node.apply_raw_block(alt_3.to_fc_bytes()?).await?;
    assert_eq!(node.head_state().await?.block_num, blk_old_num + 2);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        !req_fork.is_finished(),
        "fork rollback must clear included_block_num so old height + 2 does NOT ack"
    );

    // Now include tx_fork on the new canonical branch `alt` and advance 2 confirmations -> 202!
    let blk_new = alt.block_with(1, &[(&tx_fork, header_fork)])?;
    let blk_new_num = blk_new.block_num();
    node.apply_raw_block(blk_new.to_fc_bytes()?).await?;
    alt.advance(&[&node], 2).await?;
    let (st_fork, body_fork) = tokio::time::timeout(Duration::from_secs(5), req_fork)
        .await
        .context("tx_fork waiter timed out")???;
    assert_eq!(st_fork, 202, "{body_fork}");
    assert_eq!(
        body_fork["processed"]["block_num"].as_u64(),
        Some(u64::from(blk_new_num)),
        "must return the new canonical branch block_num: {body_fork}"
    );

    // Verify re-broadcast Prometheus counter incremented.
    let metrics_text = client
        .get(format!("http://{monitor_addr}/metrics"))
        .send()
        .await?
        .text()
        .await?;
    assert!(
        metrics_text.contains("antelope_trx_retry_acked_total 3"),
        "{metrics_text}"
    );
    assert!(
        !metrics_text.contains("antelope_trx_retry_rebroadcasts_total 0"),
        "expected >= 1 rebroadcast in metrics: {metrics_text}"
    );

    drop(peer);
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

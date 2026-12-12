use super::prr050_prr051_p2p_tests::{accept_fake_peer, expect_sync_request, send_block};
use super::prr052_prr078_runtime_tests::test_config;
use super::*;
use crate::genesis::{
    ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis,
    seed_legacy_genesis_chain_state,
};
use antelope_chain::{exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState};
use antelope_primitives::FcReader;
use antelope_wasm_frontend::WasmConfig;
use tokio::net::TcpListener;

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
    let mut reader = FcReader::new(include_bytes!(
        "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
    ));
    let mut blocks = Vec::new();
    while reader.remaining() != 0 {
        blocks.push(SignedBlock::fc_decode(&mut reader)?);
    }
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
    assert_eq!(head.last_irreversible_block_num, end - 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_snapshot_rejects_ship_even_without_finality_data() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let snapshot = tmp.path().join("legacy.bin");
    let spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    snapshot_at_15(&spec, &snapshot)?;
    for (mode, listen, dir) in [
        ("listen", Some("127.0.0.1:0".parse()?), None),
        ("archive", None, Some(tmp.path().join("history"))),
    ] {
        let mut cfg = test_config(tmp.path().join(mode), ReplayBackendKind::Mem);
        cfg.chain_id = spec.network.chain_id;
        cfg.spec = spec.clone();
        cfg.snapshot = Some(snapshot.display().to_string());
        cfg.finality_data_history = false;
        cfg.ship_listen = listen;
        cfg.ship_dir = dir;
        let error = NodeRuntime::start(cfg)
            .await
            .err()
            .context("legacy follower started a SHiP service")?;
        assert!(
            format!("{error:#}").contains("legacy DPoS follower cannot start Savanna history"),
            "{mode}: {error:#}"
        );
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
    sync_from_peer(&node, &listener, cfg.chain_id, &blocks, 16, 25).await?;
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
    sync_from_peer(&node, &listener, chain_id, &blocks, 26, 33).await?;
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}

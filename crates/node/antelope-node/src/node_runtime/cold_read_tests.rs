use super::{
    BlockLog, BlockLogConfig, BlockProvider, ChainHeadInfo, Checksum256, RuntimeBlockProvider,
};
use crate::block_log::{BEFORE_BLOCK_READ, tests::make_valid_chain};
use std::sync::mpsc;

type Block = (u32, Checksum256, Vec<u8>);

fn provider(log: BlockLog) -> RuntimeBlockProvider {
    RuntimeBlockProvider::new_with_light_cache_capacity(
        Checksum256::ZERO,
        log,
        ChainHeadInfo::default(),
        None,
        1,
    )
}

fn append(provider: &RuntimeBlockProvider, blocks: &[Block]) {
    for (num, id, raw) in blocks {
        provider
            .append_finalized_to_log_with_sync(*num, *id, raw, false)
            .unwrap();
    }
}

fn check_block(provider: &RuntimeBlockProvider, (num, id, raw): &Block) {
    assert_eq!(
        provider.get_raw_block_by_num(*num).as_deref(),
        Some(raw.as_slice())
    );
    assert_eq!(
        provider.get_raw_block_by_id(id).as_deref(),
        Some(raw.as_slice())
    );
    assert_eq!(provider.block_id_for_num(*num), Some(*id));
    let mut other = *id;
    other.0[31] ^= 1;
    assert_eq!(provider.get_raw_block_by_id(&other), None);
}

// Stop a real cache miss after resolving the file generation, before even the first
// index read. A try_write failure is deterministic and can't hang the test on regression.
fn append_during_read(provider: &RuntimeBlockProvider, block: &Block, by_id: bool, next: &[Block]) {
    std::thread::scope(|scope| {
        let (paused, ready) = mpsc::channel();
        let (resume, go) = mpsc::channel();
        let read = scope.spawn(move || {
            BEFORE_BLOCK_READ.with(|hook| {
                hook.set(Some(Box::new(move || {
                    paused.send(()).unwrap();
                    let _ = go.recv();
                })))
            });
            if by_id {
                provider.get_raw_block_by_id(&block.1)
            } else {
                provider.get_raw_block_by_num(block.0)
            }
        });
        ready.recv().unwrap();
        assert!(
            provider.cache.try_write().is_ok(),
            "reversible cache locked during cold read"
        );
        assert!(
            provider.block_log.try_write().is_ok(),
            "append locked during cold read"
        );
        append(provider, next);
        resume.send(()).unwrap();
        assert_eq!(read.join().unwrap().as_deref(), Some(block.2.as_slice()));
    });
}

#[cfg(windows)]
#[test]
fn error_5_wal_handoff_survives_pinned_read_and_restart() {
    use crate::zstd_segment::DENY_NEXT_WAL_REPLACE;

    let dir = tempfile::tempdir().unwrap();
    let config = BlockLogConfig::native_v2()
        .with_frame_blocks(2)
        .with_stride(4);
    let blocks = make_valid_chain(101, 5, 17);
    {
        let live = provider(BlockLog::open_with_config(dir.path(), config.clone()).unwrap());
        append(&live, &blocks[..1]);
        DENY_NEXT_WAL_REPLACE.set(true);
        append_during_read(&live, &blocks[0], true, &blocks[1..2]);
        assert!(
            !DENY_NEXT_WAL_REPLACE.get(),
            "first chunk did not replace the WAL"
        );
        // Seal the segment and reuse the WAL for a still-unflushed tail.
        append(&live, &blocks[2..]);
        assert_eq!(live.block_log_bounds(), (101, 105));
    }
    let reopened = provider(BlockLog::open_with_config(dir.path(), config).unwrap());
    assert_eq!(reopened.block_log_bounds(), (101, 105));
    for block in &blocks {
        check_block(&reopened, block);
    }
}

#[test]
fn cold_reads_allow_append_wal_replacement_rotation_and_eviction() {
    let blocks = make_valid_chain(101, 9, 11);
    for config in [
        BlockLogConfig::native_v1(),
        BlockLogConfig::native_v2().with_frame_blocks(2),
        BlockLogConfig::spring().with_chain_id(Checksum256([3; 32])),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let segmented = config.format != super::BlockLogFormat::NativeV1;
        let config = config.with_stride(4).with_max_retained_files(Some(1));
        let provider = provider(BlockLog::open_with_config(dir.path(), config.clone()).unwrap());
        assert_eq!(provider.block_log_bounds(), (0, 0));
        assert_eq!(provider.get_raw_block_by_num(101), None);
        append(&provider, &blocks[..1]);
        // V2 tip WAL replaced by a new generation. Spring's published last record
        // must use its old end, not an offset appended while the reader was paused.
        append_during_read(&provider, &blocks[0], false, &blocks[1..2]);
        // Active chunk/segment becomes sealed, then the active filenames are reused.
        append_during_read(&provider, &blocks[1], true, &blocks[2..5]);
        assert_eq!(provider.block_log_bounds(), (101, 105));
        check_block(&provider, &blocks[0]);
        check_block(&provider, &blocks[4]);
        // The first sealed pair is now unlinked while the lookup is still in flight.
        append_during_read(&provider, &blocks[3], false, &blocks[5..]);
        let first = if segmented { 105 } else { 101 };
        assert_eq!(provider.block_log_bounds(), (first, 109));
        assert_eq!(provider.earliest_available_block_num(), first);
        assert_eq!(provider.get_raw_block_by_num(first - 1), None);
        assert_eq!(provider.get_raw_block_by_num(110), None);
        assert_eq!(provider.get_raw_block_by_id(&Checksum256::ZERO), None);
        if segmented {
            assert_eq!(provider.get_raw_block_by_id(&blocks[3].1), None);
            assert_eq!(provider.block_id_for_num(104), None);
        }
        check_block(&provider, &blocks[4]);
        check_block(&provider, &blocks[8]);
        drop(provider);
        let reopened = self::provider(BlockLog::open_with_config(dir.path(), config).unwrap());
        assert_eq!(reopened.block_log_bounds(), (first, 109));
        for block in blocks.iter().filter(|(height, _, _)| *height >= first) {
            check_block(&reopened, block);
        }
    }
}

#[test]
fn hybrid_pins_read_only_spring_offsets_and_honors_native_retention_gap() {
    let dir = tempfile::tempdir().unwrap();
    let spring = dir.path().join("spring");
    let chain_id = Checksum256([9; 32]);
    let blocks = make_valid_chain(101, 7, 42);
    {
        let mut log =
            BlockLog::open_with_config(&spring, BlockLogConfig::spring().with_chain_id(chain_id))
                .unwrap();
        for (num, id, raw) in &blocks[..4] {
            log.append_raw_with_sync(*num, *id, raw, false).unwrap();
        }
    }
    std::fs::remove_file(spring.join("blocks.index")).unwrap();
    let config = BlockLogConfig::hybrid(&spring)
        .with_chain_id(chain_id)
        .with_hybrid_cutoff_block(102)
        .with_frame_blocks(2)
        .with_retain_blocks(Some(2));
    let provider = provider(BlockLog::open_with_config(dir.path().join("hybrid"), config).unwrap());
    assert_eq!(provider.get_raw_block_by_num(103), None);
    append_during_read(&provider, &blocks[1], true, &blocks[2..4]);
    append_during_read(&provider, &blocks[2], false, &blocks[4..]);
    assert_eq!(provider.block_log_bounds(), (101, 107));
    check_block(&provider, &blocks[0]);
    check_block(&provider, &blocks[1]);
    for (num, id, _) in &blocks[2..5] {
        assert_eq!(provider.get_raw_block_by_num(*num), None);
        assert_eq!(provider.get_raw_block_by_id(id), None);
        assert_eq!(provider.block_id_for_num(*num), None);
    }
    check_block(&provider, &blocks[5]);
    check_block(&provider, &blocks[6]);
}

#[test]
fn cold_reads_reject_corrupt_record_trailers() {
    use std::io::{Read, Seek, SeekFrom, Write};

    let blocks = make_valid_chain(101, 1, 19);
    for (config, file) in [
        (BlockLogConfig::native_v1(), "blocks.log"),
        (BlockLogConfig::native_v2(), "blocks_tip.wal"),
        (
            BlockLogConfig::spring().with_chain_id(Checksum256([3; 32])),
            "blocks.log",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let provider = provider(BlockLog::open_with_config(dir.path(), config).unwrap());
        append(&provider, &blocks);
        check_block(&provider, &blocks[0]);
        assert_eq!(provider.cold_reads.failures(), (false, 0));
        let mut log = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(dir.path().join(file))
            .unwrap();
        let mut byte = [0];
        log.seek(SeekFrom::End(-1)).unwrap();
        log.read_exact(&mut byte).unwrap();
        log.seek(SeekFrom::End(-1)).unwrap();
        log.write_all(&[byte[0] ^ 1]).unwrap();
        assert_eq!(provider.get_raw_block_by_num(101), None);
        assert_eq!(provider.get_raw_block_by_id(&blocks[0].1), None);
        assert_eq!(provider.cold_reads.failures(), (true, 1));
    }
}

#[test]
fn sealed_offset_readers_finish_after_spring_unlinks_their_shared_pair() {
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let blocks = make_valid_chain(101, 9, 19);
    let retained = dir.path().join("retained");
    let config = BlockLogConfig::spring()
        .with_chain_id(Checksum256([3; 32]))
        .with_retained_dir(Some(retained.clone()))
        .with_stride(4)
        .with_max_retained_files(Some(1));
    let provider = &provider(BlockLog::open_with_config(dir.path(), config).unwrap());
    append(provider, &blocks[..5]);
    let old = ["blocks-101-104.log", "blocks-101-104.index"].map(|name| retained.join(name));
    assert!(old.iter().all(|p| p.exists()));

    std::thread::scope(|scope| {
        let (paused, ready) = mpsc::channel();
        let mut readers = Vec::new();
        let mut resumes = Vec::new();
        for (num, id, _) in &blocks[..4] {
            let (resume, go) = mpsc::channel();
            resumes.push(resume);
            let paused = paused.clone();
            readers.push(scope.spawn(move || {
                BEFORE_BLOCK_READ.with(|hook| {
                    hook.set(Some(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = go.recv();
                    })));
                });
                if num % 2 == 0 {
                    provider.get_raw_block_by_id(id)
                } else {
                    provider.get_raw_block_by_num(*num)
                }
            }));
        }
        for _ in &readers {
            ready
                .recv_timeout(Duration::from_secs(10))
                .expect("pin old segment");
        }
        append(provider, &blocks[5..]);
        assert!(old.iter().all(|p| !p.exists()));
        assert_eq!(provider.get_raw_block_by_num(101), None);
        assert_eq!(provider.get_raw_block_by_id(&blocks[3].1), None);
        for resume in resumes {
            resume.send(()).unwrap();
        }
        for (reader, (_, _, raw)) in readers.into_iter().zip(&blocks) {
            assert_eq!(reader.join().unwrap().as_ref(), Some(raw));
        }
    });
    check_block(provider, &blocks[4]);
    assert_eq!(provider.cold_reads.failures(), (false, 0));
}

#[test]
fn unwinding_during_a_pinned_read_returns_the_permit() {
    let dir = tempfile::tempdir().unwrap();
    let provider =
        provider(BlockLog::open_with_config(dir.path(), BlockLogConfig::native_v1()).unwrap());
    let blocks = make_valid_chain(101, 1, 23);
    append(&provider, &blocks);
    BEFORE_BLOCK_READ.with(|hook| hook.set(Some(Box::new(|| panic!("injected read panic")))));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        provider.get_raw_block_by_num(101)
    }));
    assert!(result.is_err());
    assert_eq!(provider.cold_reads.active_count(), 0);
    check_block(&provider, &blocks[0]);
}

#[test]
fn http_permit_wait_observes_request_deadline_and_cancellation() {
    use crate::http_api::{
        ApiError, BlockLookup, RequestContext, SpringRpcError, enter_request_context,
    };
    use std::sync::{Arc, atomic::AtomicBool};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let provider =
        &provider(BlockLog::open_with_config(dir.path(), BlockLogConfig::native_v1()).unwrap());
    let blocks = make_valid_chain(101, 1, 21);
    append(provider, &blocks);
    std::thread::scope(|scope| {
        let holds = provider.cold_reads.hold_all();
        let (waiting, queued) = mpsc::channel();
        provider.cold_reads.on_wait.set(waiting).unwrap();
        let (finished, done) = mpsc::channel();
        let id = blocks[0].1;
        scope.spawn(move || {
            for lookup in [BlockLookup::Num(101), BlockLookup::Id(id)] {
                let deadline = Instant::now() + Duration::from_millis(50);
                let _ctx = enter_request_context(RequestContext {
                    deadline,
                    cancel: Arc::new(AtomicBool::new(false)),
                });
                assert!(matches!(
                    provider.signed_block(lookup),
                    Err(ApiError::Spring(SpringRpcError::DeadlineException(_)))
                ));
                assert!(Instant::now() >= deadline);
            }
            finished.send(()).unwrap();
        });
        // Bound the test even if a regression makes acquisition wait forever.
        queued
            .recv_timeout(Duration::from_secs(5))
            .expect("HTTP lookup didn't queue");
        done.recv_timeout(Duration::from_secs(5))
            .expect("waiter outlived its deadlines");
        drop(holds);
    });
    {
        let _ctx = enter_request_context(RequestContext {
            deadline: Instant::now() + Duration::from_secs(60),
            cancel: Arc::new(AtomicBool::new(true)),
        });
        assert_eq!(provider.get_raw_block_by_num(101), None);
        assert_eq!(provider.block_id_for_num(101), None);
    }
    assert!(provider.signed_block(BlockLookup::Num(101)).is_ok());
    assert!(matches!(
        provider.signed_block(BlockLookup::Num(102)),
        Err(ApiError::UnknownBlock(_))
    ));
    assert_eq!(provider.cold_reads.failures(), (false, 0));
}

#[test]
fn a_full_peer_budget_leaves_room_for_a_writer_and_an_http_read() {
    use crate::http_api::{BlockLookup, RequestContext, enter_request_context};
    use crate::p2p_server::MAX_PEER_BLOCK_JOBS;
    use std::sync::{Arc, atomic::AtomicBool};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let provider =
        &provider(BlockLog::open_with_config(dir.path(), BlockLogConfig::native_v1()).unwrap());
    let blocks = make_valid_chain(101, 2, 27);
    append(provider, &blocks);
    std::thread::scope(|scope| {
        // Pin a real read for every possible peer job, then one writer read.
        // Keep them paused until the HTTP handler has returned.
        let (paused, ready) = mpsc::channel();
        let mut resumes = Vec::new();
        for _ in 0..=MAX_PEER_BLOCK_JOBS {
            let (resume, go) = mpsc::channel();
            resumes.push(resume);
            let paused = paused.clone();
            scope.spawn(move || {
                BEFORE_BLOCK_READ.with(|hook| {
                    hook.set(Some(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = go.recv();
                    })));
                });
                assert!(provider.get_raw_block_by_num(101).is_some());
            });
        }
        for _ in &resumes {
            ready
                .recv_timeout(Duration::from_secs(5))
                .expect("peer or writer could not pin");
        }
        let _ctx = enter_request_context(RequestContext {
            deadline: Instant::now() + Duration::from_secs(1),
            cancel: Arc::new(AtomicBool::new(false)),
        });
        assert!(provider.signed_block(BlockLookup::Id(blocks[1].1)).is_ok());
        for resume in resumes {
            resume.send(()).unwrap();
        }
    });
}

#[test]
fn saturated_cold_reads_leave_descriptors_and_locks_available_for_rotation() {
    use super::cold_reads::MAX_READERS;
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let blocks = make_valid_chain(101, 5, 17);
    let config = BlockLogConfig::native_v2()
        .with_stride(4)
        .with_frame_blocks(2);
    let provider = &provider(BlockLog::open_with_config(dir.path(), config).unwrap());
    append(provider, &blocks[..2]);
    std::thread::scope(|scope| {
        // Each paused active reader holds two independent file handles.
        let (paused, ready) = mpsc::channel();
        let mut resumes = Vec::new();
        let mut readers = Vec::new();
        for _ in 0..MAX_READERS {
            let (resume, go) = mpsc::channel();
            resumes.push(resume);
            let paused = paused.clone();
            readers.push(scope.spawn(move || {
                BEFORE_BLOCK_READ.with(|hook| {
                    hook.set(Some(Box::new(move || {
                        paused.send(()).unwrap();
                        let _ = go.recv();
                    })));
                });
                provider.get_raw_block_by_num(101)
            }));
        }
        let timeout = Duration::from_secs(10);
        for _ in 0..MAX_READERS {
            ready.recv_timeout(timeout).expect("reader did not pin");
        }

        let (waiting, queued) = mpsc::channel();
        provider.cold_reads.on_wait.set(waiting).unwrap();
        let lookup = scope.spawn(|| provider.block_id_for_num(102));
        queued
            .recv_timeout(timeout)
            .expect("ID lookup bypassed the shared limit");
        assert!(provider.cache.try_write().is_ok());
        assert!(provider.block_log.try_write().is_ok());
        append(provider, &blocks[2..]); // rotate, then reuse the active names
        for resume in resumes {
            resume.send(()).unwrap();
        }
        for read in readers {
            assert_eq!(
                read.join().unwrap().as_deref(),
                Some(blocks[0].2.as_slice())
            );
        }
        assert_eq!(lookup.join().unwrap(), Some(blocks[1].1));
        check_block(provider, &blocks[4]);
        assert_eq!(provider.cold_reads.failures(), (false, 0));
    });
}

#[test]
fn missing_sealed_file_is_a_pin_error_not_a_retention_miss() {
    let dir = tempfile::tempdir().unwrap();
    let blocks = make_valid_chain(101, 4, 23);
    let config = BlockLogConfig::spring()
        .with_chain_id(Checksum256([3; 32]))
        .with_stride(4)
        .with_retained_dir(Some(dir.path().join("retained")));
    let provider = provider(BlockLog::open_with_config(dir.path(), config).unwrap());
    append(&provider, &blocks);
    assert_eq!(provider.block_id_for_num(100), None);
    assert_eq!(provider.get_raw_block_by_num(105), None);
    assert_eq!(provider.cold_reads.failures(), (false, 0));
    let path = dir.path().join("retained/blocks-101-104.index");
    let backup = path.with_extension("saved");
    std::fs::rename(&path, &backup).unwrap();
    assert_eq!(provider.block_id_for_num(101), None);
    assert_eq!(provider.cold_reads.failures(), (true, 0));
    std::fs::rename(backup, path).unwrap();
    check_block(&provider, &blocks[0]);
    assert_eq!(provider.cold_reads.failures(), (true, 0));
}

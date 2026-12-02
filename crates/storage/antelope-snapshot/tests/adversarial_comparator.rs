//! Independent Spring-derived adversarial tests for `antelope-snapshot` comparator strictness:
//! 1. Declared row count vs actual row data mismatch MUST fail (both regular & contract sections).
//! 2. Duplicate section in a snapshot MUST NOT overwrite the first (reject or first-wins).
//! 3. Two snapshots both missing the same required consensus section MUST NOT compare equal.
//! 4. `block_summary_object` rows swapped at different positional slots (`block_num & 0xffff`)
//!    MUST report a diff!
//!
//! Derived directly from MIT `AntelopeIO/spring` (`e6a99f68b`):
//! - `libraries/chain/snapshot.cpp` (`ostream_snapshot_writer`, `istream_snapshot_reader`)
//! - `libraries/chain/controller.cpp` (`add_to_snapshot`, `add_contract_rows_to_snapshot`,
//!   `block_summary_object` slot = `block_num & 0xffff`)

use antelope_primitives::codec::FcWriter;
use antelope_snapshot::{
    CompareOptions, SnapshotSection, SnapshotSource, compare_snapshots, summarize_snapshot,
};

const SPRING_SNAPSHOT_MAGIC: u32 = 0x3051_0550;
const SPRING_SNAPSHOT_FORMAT_VERSION: u32 = 1;
const SPRING_CHAIN_SNAPSHOT_V8: u32 = 8;

/// Build a raw Spring portable binary snapshot from `(section_name, declared_rows, payload)` tuples.
/// Matches `ostream_snapshot_writer` (`libraries/chain/snapshot.cpp:138-201`) byte-for-byte.
fn build_raw_snapshot(sections: &[(&str, u64, Vec<u8>)]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(&SPRING_SNAPSHOT_MAGIC.to_le_bytes());
    buf.extend_from_slice(&SPRING_SNAPSHOT_FORMAT_VERSION.to_le_bytes());

    for (name, declared_rows, payload) in sections {
        let section_size = 8u64 + (name.len() as u64) + 1 + (payload.len() as u64);
        buf.extend_from_slice(&section_size.to_le_bytes());
        buf.extend_from_slice(&declared_rows.to_le_bytes());
        buf.extend_from_slice(name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(payload);
    }

    // EOF marker = u64::MAX
    buf.extend_from_slice(&u64::MAX.to_le_bytes());
    buf
}

fn encode_account_row(name_raw: u64, creation_slot: u32, abi: &[u8]) -> Vec<u8> {
    let mut w = FcWriter::new();
    w.write_raw(&name_raw.to_le_bytes());
    w.write_raw(&creation_slot.to_le_bytes());
    w.write_bytes(abi).unwrap();
    w.into_bytes()
}

/// Build a valid complete 25-section Spring v8 snapshot from `ChainState` with customizable
/// accounts, KV rows, and `block_summary_object` entries, then parse it into raw
/// `(name, declared_rows, payload)` frames so adversarial mutations can be applied cleanly!
fn build_baseline_v8_sections(
    accounts: &[(u64, u32)],
    block_summaries: &[(u16, [u8; 32])],
    kv_entries: &[(u64, u64, u64, u64, &[u8])],
) -> Vec<(String, u64, Vec<u8>)> {
    use antelope_snapshot::stream::SnapshotFrameReader;
    use antelope_state::types::{
        AccountRow, BlockHeader, BlockRef, BlockStateDataV8, BlockStateV8, BlockSummaryRow,
        DynamicGlobalPropertyRow, FinalityCore, GlobalPropertyRow, ProtocolStateRow, QcLink,
        ResourceLimitsConfigRow, ResourceLimitsStateRow,
    };
    use antelope_state::{ChainState, ReversibleLimits};

    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    let mut head_block_id = [0x11u8; 32];
    head_block_id[..4].copy_from_slice(&100u32.to_be_bytes());
    state
        .put_block_state(&BlockStateDataV8 {
            legacy: None,
            savanna: Some(BlockStateV8 {
                block_id: head_block_id,
                header: BlockHeader {
                    timestamp: 1000,
                    producer: 0x5530_EA00_0000_0000,
                    confirmed: 0,
                    previous: [0x10u8; 32],
                    transaction_mroot: [0u8; 32],
                    action_mroot: [0u8; 32],
                    schedule_version: 1 << 31,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                activated_protocol_features: Some(Vec::new()),
                core: FinalityCore {
                    links: vec![QcLink {
                        source_block_num: 100,
                        target_block_num: 100,
                        is_link_strong: false,
                    }],
                    refs: vec![BlockRef {
                        block_id: head_block_id,
                        timestamp: 1000,
                        finality_digest: [0x22u8; 32],
                        active_policy_generation: 1,
                        pending_policy_generation: 0,
                    }],
                    genesis_timestamp: 1000,
                },
                active_finalizer_policy: None,
                active_proposer_policy: None,
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: Vec::new(),
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: None,
                finalizer_policy_generation: 1,
                last_pending_finalizer_policy_digest: [0u8; 32],
                last_pending_finalizer_policy_start_timestamp: 0,
                valid: None,
            }),
        })
        .unwrap();
    state
        .put_global_property(&GlobalPropertyRow::default())
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow::default())
        .unwrap();
    state
        .put_dynamic_global_property(&DynamicGlobalPropertyRow::default())
        .unwrap();
    state
        .put_resource_limits_state(&ResourceLimitsStateRow::default())
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow::default())
        .unwrap();

    for &(name, creation_date) in accounts {
        state
            .put_account(&AccountRow {
                name,
                creation_date,
                abi: Vec::new(),
            })
            .unwrap();
    }
    for &(slot, block_id) in block_summaries {
        state
            .put_block_summary(slot, &BlockSummaryRow { block_id })
            .unwrap();
    }
    for &(code, scope, table, pk, val) in kv_entries {
        let payer = code;
        state.kv_store(code, scope, table, payer, pk, val).unwrap();
    }

    let mut raw = Vec::new();
    state.export_to_v8_snapshot_writer(&mut raw).unwrap();

    // Parse back into exact (name, declared_rows, payload) frames
    let mut reader = SnapshotFrameReader::open(SnapshotSource::Bytes(&raw), false).unwrap();
    let mut frames = Vec::new();
    // Prepend chain_snapshot_header (consumed by SnapshotFrameReader::open)
    frames.push((
        SnapshotSection::ChainSnapshotHeader
            .section_name()
            .to_string(),
        1u64,
        SPRING_CHAIN_SNAPSHOT_V8.to_le_bytes().to_vec(),
    ));
    while let Some(frame) = reader.next_section().unwrap() {
        let mut s = reader.section_stream(&frame);
        let payload = s.read_all_bounded(64 * 1024 * 1024).unwrap();
        frames.push((frame.name, frame.rows, payload));
    }
    frames
}

fn assemble_frames(frames: &[(String, u64, Vec<u8>)]) -> Vec<u8> {
    let borrowed: Vec<(&str, u64, Vec<u8>)> = frames
        .iter()
        .map(|(n, r, p)| (n.as_str(), *r, p.clone()))
        .collect();
    build_raw_snapshot(&borrowed)
}

// =============================================================================
// 1. Declared row count vs actual row data mismatch MUST fail
// =============================================================================

#[test]
fn comparator_rejects_declared_row_count_mismatch_in_contract_section() {
    let code = 0x5530_EA00_0000_0000u64; // "eosio"
    let base_frames = build_baseline_v8_sections(
        &[(code, 1)],
        &[(0, [0x01; 32])],
        &[(code, code, code, 42, b"hello")],
    );
    let clean_bytes = assemble_frames(&base_frames);

    // Baseline sanity check: clean snapshot summarizes and equals itself
    let summary = summarize_snapshot(
        SnapshotSource::Bytes(&clean_bytes),
        CompareOptions::default(),
    )
    .expect("clean exported v8 snapshot must summarize cleanly");
    assert!(summary.standard_sections_present >= 24);
    let self_diff = compare_snapshots(
        SnapshotSource::Bytes(&clean_bytes),
        SnapshotSource::Bytes(&clean_bytes),
        CompareOptions::default(),
    )
    .expect("clean self-compare must succeed");
    assert!(self_diff.is_equivalent());

    // Locate `eosio::chain::key_value_object` (1 chunk with 1 row -> declared_rows = 3: tid + size + row)
    let kv_name = SnapshotSection::KeyValue.section_name();
    let kv_idx = base_frames
        .iter()
        .position(|(n, _, _)| n == kv_name)
        .expect("baseline must contain key_value_object section");
    let true_declared = base_frames[kv_idx].1;
    assert_eq!(
        true_declared, 3,
        "1 table chunk + 1 kv row = 3 declared rows in Spring"
    );

    // Case 1A: declared_rows inflated (+1) relative to actual chunk data -> MUST FAIL!
    let mut inflated = base_frames.clone();
    inflated[kv_idx].1 = true_declared + 1;
    let inflated_bytes = assemble_frames(&inflated);
    assert!(
        summarize_snapshot(
            SnapshotSource::Bytes(&inflated_bytes),
            CompareOptions::default()
        )
        .is_err(),
        "inflated declared row count in key_value_object MUST fail summarize_snapshot"
    );
    assert!(
        compare_snapshots(
            SnapshotSource::Bytes(&clean_bytes),
            SnapshotSource::Bytes(&inflated_bytes),
            CompareOptions::default(),
        )
        .is_err(),
        "inflated declared row count in key_value_object MUST fail compare_snapshots"
    );

    // Case 1B: declared_rows deflated (-1) relative to actual chunk data -> MUST FAIL!
    let mut deflated = base_frames.clone();
    deflated[kv_idx].1 = true_declared - 1;
    let deflated_bytes = assemble_frames(&deflated);
    assert!(
        summarize_snapshot(
            SnapshotSource::Bytes(&deflated_bytes),
            CompareOptions::default()
        )
        .is_err(),
        "deflated declared row count in key_value_object MUST fail"
    );

    // Case 1C: declared_rows == 0 while non-empty chunk data exists -> MUST FAIL!
    let mut zero_declared = base_frames.clone();
    zero_declared[kv_idx].1 = 0;
    let zero_bytes = assemble_frames(&zero_declared);
    assert!(
        summarize_snapshot(
            SnapshotSource::Bytes(&zero_bytes),
            CompareOptions::default()
        )
        .is_err(),
        "declared_rows=0 with non-empty key_value_object payload MUST fail"
    );

    // Case 1D: declared_rows mismatch on a regular (non-contract) section (`account_object`)
    let acct_name = SnapshotSection::Account.section_name();
    let acct_idx = base_frames
        .iter()
        .position(|(n, _, _)| n == acct_name)
        .unwrap();
    let mut bad_acct_more = base_frames.clone();
    bad_acct_more[acct_idx].1 += 1; // claims 2 rows, payload only has 1
    assert!(
        summarize_snapshot(
            SnapshotSource::Bytes(&assemble_frames(&bad_acct_more)),
            CompareOptions::default()
        )
        .is_err(),
        "short data vs declared_rows in account_object MUST fail"
    );

    // Extra row bytes in account_object when declared_rows = 1 (with allow_trailing_bytes = false)
    let mut bad_acct_extra = base_frames;
    bad_acct_extra[acct_idx]
        .2
        .extend_from_slice(&encode_account_row(0x3210_0000_0000_0000, 2, &[]));
    let strict_opts = CompareOptions {
        allow_trailing_bytes: false,
        ..CompareOptions::default()
    };
    assert!(
        summarize_snapshot(
            SnapshotSource::Bytes(&assemble_frames(&bad_acct_extra)),
            strict_opts,
        )
        .is_err(),
        "extra unparsed row bytes in account_object MUST fail under strict trailing check"
    );
}

// =============================================================================
// 2. Duplicate section in a snapshot MUST NOT overwrite the first
// =============================================================================

#[test]
fn comparator_never_lets_duplicate_section_overwrite_first() {
    let alice = 0x3490_6940_0000_0000u64;
    let bob = 0x3D23_0000_0000_0000u64;

    let frames_alice = build_baseline_v8_sections(&[(alice, 10)], &[(0, [0x01; 32])], &[]);
    let frames_bob = build_baseline_v8_sections(&[(bob, 20)], &[(0, [0x01; 32])], &[]);

    let acct_name = SnapshotSection::Account.section_name();
    let bob_acct_frame = frames_bob
        .iter()
        .find(|(n, _, _)| n == acct_name)
        .cloned()
        .unwrap();

    // Craft `dup_snapshot`: contains FIRST account_object=[alice], THEN a SECOND account_object=[bob].
    // Spring `nodeos` reads the FIRST section (`[alice]`) and ignores the second.
    // A comparator that overwrites first with second would falsely declare `dup_snapshot == bob`!
    let mut dup_frames = frames_alice.clone();
    dup_frames.push(bob_acct_frame);

    let dup_bytes = assemble_frames(&dup_frames);
    let bob_bytes = assemble_frames(&frames_bob);
    let alice_bytes = assemble_frames(&frames_alice);

    // Comparing `dup_snapshot` against `bob_snapshot` MUST NEVER say equivalent!
    // (Either returns `Err` rejecting duplicate section, or returns `Ok` with `!is_equivalent()`.)
    match compare_snapshots(
        SnapshotSource::Bytes(&dup_bytes),
        SnapshotSource::Bytes(&bob_bytes),
        CompareOptions::default(),
    ) {
        Err(_) => {
            // Strict rejection of duplicate sections — safest and preferred!
        }
        Ok(report) => {
            assert!(
                !report.is_equivalent(),
                "duplicate section overwrote first section: comparator falsely claimed dup([alice],[bob]) == [bob]!"
            );
        }
    }

    // Also test reverse order (`bob` as LHS, `dup` as RHS)
    match compare_snapshots(
        SnapshotSource::Bytes(&bob_bytes),
        SnapshotSource::Bytes(&dup_bytes),
        CompareOptions::default(),
    ) {
        Err(_) => {}
        Ok(report) => {
            assert!(
                !report.is_equivalent(),
                "duplicate section on RHS falsely matched second section!"
            );
        }
    }

    // Even comparing `dup` against itself or `alice`: if duplicate sections are rejected,
    // `summarize_snapshot` rejects it; if first-wins with diff, `alice != bob` held above.
    let _ = alice_bytes;
}

// =============================================================================
// 3. Two snapshots both missing the same required consensus section MUST NOT compare equal
// =============================================================================

#[test]
fn comparator_rejects_two_snapshots_mutually_missing_required_section() {
    let alice = 0x3490_6940_0000_0000u64;
    let base_frames = build_baseline_v8_sections(&[(alice, 10)], &[(0, [0x01; 32])], &[]);

    // Drop a required consensus section from BOTH LHS and RHS (e.g., `permission_object`,
    // `account_object`, `global_property_object`, `block_summary_object`).
    for required_section in [
        SnapshotSection::Permission,
        SnapshotSection::Account,
        SnapshotSection::GlobalProperty,
        SnapshotSection::BlockSummary,
    ] {
        let missing_name = required_section.section_name();
        let stripped: Vec<(String, u64, Vec<u8>)> = base_frames
            .iter()
            .filter(|(n, _, _)| n != missing_name)
            .cloned()
            .collect();
        assert_eq!(
            stripped.len() + 1,
            base_frames.len(),
            "section {missing_name} must exist in baseline"
        );
        let stripped_bytes = assemble_frames(&stripped);

        // Even with `CompareOptions::default()`, two snapshots BOTH missing a required
        // consensus section MUST NOT report `is_equivalent() == true`!
        match compare_snapshots(
            SnapshotSource::Bytes(&stripped_bytes),
            SnapshotSource::Bytes(&stripped_bytes),
            CompareOptions::default(),
        ) {
            Err(_) => {
                // Returned MissingSection error — good!
            }
            Ok(report) => {
                assert!(
                    !report.is_equivalent(),
                    "two snapshots both missing required section `{missing_name}` MUST NOT compare equal!"
                );
            }
        }
    }
}

// =============================================================================
// 4. Swapped `block_summary_object` positional slots (`block_num & 0xffff`) MUST diff!
// =============================================================================

#[test]
fn comparator_detects_swapped_block_summary_positional_slots() {
    let alice = 0x3490_6940_0000_0000u64;
    let id_a = [0xAAu8; 32];
    let id_b = [0xBBu8; 32];

    // Snapshot 1: slot 1 -> id_a, slot 2 -> id_b
    let frames_1 = build_baseline_v8_sections(&[(alice, 10)], &[(1, id_a), (2, id_b)], &[]);
    // Snapshot 2: slot 1 -> id_b, slot 2 -> id_a (IDENTICAL multiset of block_ids, SWAPPED TaPoS slots!)
    let frames_2 = build_baseline_v8_sections(&[(alice, 10)], &[(1, id_b), (2, id_a)], &[]);

    let bytes_1 = assemble_frames(&frames_1);
    let bytes_2 = assemble_frames(&frames_2);

    // Must report a diff under BOTH `normalize_by_id_order = true` (default) AND `false`!
    for normalize in [true, false] {
        let opts = CompareOptions {
            normalize_by_id_order: normalize,
            ..CompareOptions::default()
        };
        let report = compare_snapshots(
            SnapshotSource::Bytes(&bytes_1),
            SnapshotSource::Bytes(&bytes_2),
            opts,
        )
        .expect("valid v8 snapshots with swapped block_summary slots must compare cleanly");

        assert!(
            !report.is_equivalent(),
            "swapped block_summary_object TaPoS slots MUST NOT compare equal (normalize={normalize})!"
        );
        assert!(
            report
                .diffs
                .iter()
                .any(|d| d.section == SnapshotSection::BlockSummary),
            "diff MUST pinpoint SnapshotSection::BlockSummary (normalize={normalize}); got: {:?}",
            report.diffs
        );
    }

    // Also test moving a single non-zero block_summary from slot 5 to slot 42
    // (same multiset of 1 non-zero + 65535 zero rows, different TaPoS slot!)
    let frames_slot5 = build_baseline_v8_sections(&[(alice, 10)], &[(5, id_a)], &[]);
    let frames_slot42 = build_baseline_v8_sections(&[(alice, 10)], &[(42, id_a)], &[]);
    let report_shifted = compare_snapshots(
        SnapshotSource::Bytes(&assemble_frames(&frames_slot5)),
        SnapshotSource::Bytes(&assemble_frames(&frames_slot42)),
        CompareOptions::default(),
    )
    .expect("shifted block_summary snapshots must compare cleanly");
    assert!(
        !report_shifted.is_equivalent(),
        "shifting a block_summary_object row from slot 5 to slot 42 MUST report a diff!"
    );
    assert!(
        report_shifted
            .diffs
            .iter()
            .any(|d| d.section == SnapshotSection::BlockSummary)
    );
}

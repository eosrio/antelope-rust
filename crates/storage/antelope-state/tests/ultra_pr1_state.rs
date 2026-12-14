//! PR 1 state tests for `ProtocolProfile::UltraV1`:
//! - Explicit persistent state DB `ProtocolProfile` identity (`Spring` / `WireSysioV1` / `UltraV1`)
//! - Undo-session rollback for `ultra_veto_enabled` and `tx_ranking_algorithm`
//! - Profile-aware Ultra `GlobalPropertyRow` 73-byte `chain_config` snapshot encode/decode & round-trip

use std::sync::Arc;

use antelope_primitives::ProtocolProfile;
use antelope_state::backend::{DurabilityMode, RedbBackend};
use antelope_state::types::{
    BlockStateDataV8, BlockStateV8, ChainConfig, DynamicGlobalPropertyRow, GlobalPropertyRow,
    ProducerAuthoritySchedule, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsStateRow,
    WasmConfig,
};
use antelope_state::{
    ChainState, MdbxBackend, MdbxOptions, ReversibleLimits, SINGLETON_KEY, SnapshotLoadOptions,
    StateStore, StorageSlot, UndoLevel, UndoSession, decode_ultra_global_property_row,
    encode_ultra_global_property_row,
};
use hyperion_snapshot::{BinReader, BinWriter};

fn sample_global_property() -> GlobalPropertyRow {
    GlobalPropertyRow {
        proposed_schedule_block_num: Some(42),
        proposed_schedule: ProducerAuthoritySchedule::default(),
        configuration: ChainConfig {
            max_block_net_usage: 1_048_576,
            target_block_net_usage_pct: 1_000,
            max_transaction_net_usage: 786_432,
            base_per_transaction_net_usage: 12,
            net_usage_leeway: 500,
            context_free_discount_net_usage_num: 20,
            context_free_discount_net_usage_den: 100,
            max_block_cpu_usage: 200_000,
            target_block_cpu_usage_pct: 1_000,
            max_transaction_cpu_usage: 150_000,
            min_transaction_cpu_usage: 100,
            max_transaction_lifetime: 3_600,
            deferred_trx_expiration_window: 600,
            max_transaction_delay: 3_888_000,
            max_inline_action_size: 524_288,
            max_inline_action_depth: 6,
            max_authority_depth: 6,
            max_action_return_value_size: 256,
        },
        chain_id: [0xAB; 32],
        wasm_configuration: WasmConfig {
            max_mutable_global_bytes: 1024,
            max_table_elements: 1024,
            max_section_elements: 8192,
            max_linear_memory_init: 65536,
            max_func_local_bytes: 8192,
            max_nested_structures: 1024,
            max_symbol_bytes: 8192,
            max_module_bytes: 20 * 1024 * 1024,
            max_code_bytes: 20 * 1024 * 1024,
            max_pages: 528,
            max_call_depth: 251,
        },
    }
}

#[test]
fn persistent_redb_and_mdbx_refuse_reopen_under_mismatched_protocol_profile() {
    let profiles = [
        ProtocolProfile::Spring,
        ProtocolProfile::WireSysioV1,
        ProtocolProfile::UltraV1,
    ];

    // 1. Redb persistent store identity test across all 3x3 profile pairs.
    for created in profiles {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state.redb");
        {
            let backend =
                Arc::new(RedbBackend::open_or_create(&path, DurabilityMode::Durable).unwrap());
            let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
            state
                .bind_or_verify_protocol_profile(created)
                .expect("bind initial profile");
            assert_eq!(state.backend_protocol_profile().unwrap(), Some(created));
        }
        // Reopen with matching profile -> succeeds; mismatched -> fails closed.
        for reopen in profiles {
            let backend =
                Arc::new(RedbBackend::open_or_create(&path, DurabilityMode::Durable).unwrap());
            let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
            let res = state.bind_or_verify_protocol_profile(reopen);
            if reopen == created {
                res.expect("matching profile reopen must succeed");
            } else {
                let err = res
                    .expect_err("mismatched profile reopen must fail closed")
                    .to_string();
                assert!(
                    err.contains("protocol profile mismatch"),
                    "unexpected error: {err}"
                );
            }
        }
    }

    // 2. MDBX persistent store identity test across Spring <-> UltraV1.
    let dir = tempfile::tempdir().expect("tempdir");
    let mdbx_path = dir.path().join("state-mdbx");
    {
        let backend = Arc::new(
            MdbxBackend::open_or_create_with_options(
                &mdbx_path,
                DurabilityMode::Durable,
                MdbxOptions::default(),
            )
            .unwrap(),
        );
        let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
        state
            .bind_or_verify_protocol_profile(ProtocolProfile::UltraV1)
            .expect("bind UltraV1");
    }
    {
        let backend = Arc::new(
            MdbxBackend::open_or_create_with_options(
                &mdbx_path,
                DurabilityMode::Durable,
                MdbxOptions::default(),
            )
            .unwrap(),
        );
        let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
        assert!(
            state
                .bind_or_verify_protocol_profile(ProtocolProfile::Spring)
                .is_err(),
            "reopening UltraV1 MDBX store under Spring must fail"
        );
        state
            .bind_or_verify_protocol_profile(ProtocolProfile::UltraV1)
            .expect("reopening UltraV1 MDBX store under UltraV1 must succeed");
    }

    // 3. Unlabeled populated stores (legacy Spring DB & unlabeled Wire `wire_block_state:v1` DB)
    //    must refuse reopening under mismatched profiles via both `verify_protocol_profile` and
    //    `bind_or_verify_protocol_profile`.
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("unlabeled-wire.redb");
        {
            let backend =
                Arc::new(RedbBackend::open_or_create(&path, DurabilityMode::Durable).unwrap());
            let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
            state
                .put_slot_slice(
                    StorageSlot::SnapshotMeta,
                    b"wire_block_state:v1",
                    vec![1, 2, 3],
                )
                .unwrap();
            state.flush_uncommitted_to_finalized().unwrap();
        }
        let backend =
            Arc::new(RedbBackend::open_or_create(&path, DurabilityMode::Durable).unwrap());
        let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
        assert!(
            state
                .verify_protocol_profile(ProtocolProfile::Spring)
                .is_err(),
            "unlabeled wire_block_state:v1 DB must fail under Spring"
        );
        assert!(
            state
                .verify_protocol_profile(ProtocolProfile::UltraV1)
                .is_err(),
            "unlabeled wire_block_state:v1 DB must fail under UltraV1"
        );
        state
            .bind_or_verify_protocol_profile(ProtocolProfile::WireSysioV1)
            .expect("unlabeled wire_block_state:v1 DB must succeed under WireSysioV1");
    }
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("unlabeled-spring.redb");
        {
            let backend =
                Arc::new(RedbBackend::open_or_create(&path, DurabilityMode::Durable).unwrap());
            let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
            state
                .put_global_property(&sample_global_property())
                .unwrap();
            state.flush_uncommitted_to_finalized().unwrap();
        }
        let backend =
            Arc::new(RedbBackend::open_or_create(&path, DurabilityMode::Durable).unwrap());
        let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
        assert!(
            state
                .verify_protocol_profile(ProtocolProfile::UltraV1)
                .is_err(),
            "unlabeled populated Spring DB must fail under UltraV1"
        );
        assert!(
            state
                .verify_protocol_profile(ProtocolProfile::WireSysioV1)
                .is_err(),
            "unlabeled populated Spring DB must fail under WireSysioV1"
        );
        state
            .bind_or_verify_protocol_profile(ProtocolProfile::Spring)
            .expect("unlabeled populated Spring DB must succeed under Spring");
    }
}

#[test]
fn ultra_veto_and_tx_ranking_algorithm_participate_in_undo_sessions() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    assert_eq!(state.get_ultra_veto_enabled().unwrap(), 1);
    assert_eq!(state.get_ultra_tx_ranking_algorithm().unwrap(), 0);

    // Aborted transaction rolls back both fields.
    {
        let mut tx = state.begin_undo_session(UndoLevel::Transaction).unwrap();
        tx.put_ultra_veto_enabled(0).unwrap();
        tx.put_ultra_tx_ranking_algorithm(1).unwrap();
        assert_eq!(tx.get_ultra_veto_enabled().unwrap(), 0);
        assert_eq!(tx.get_ultra_tx_ranking_algorithm().unwrap(), 1);
        tx.undo().unwrap();
    }
    assert_eq!(state.get_ultra_veto_enabled().unwrap(), 1);
    assert_eq!(state.get_ultra_tx_ranking_algorithm().unwrap(), 0);

    // Squashed transaction persists both fields.
    {
        let mut tx = state.begin_undo_session(UndoLevel::Transaction).unwrap();
        tx.put_ultra_veto_enabled(0).unwrap();
        tx.put_ultra_tx_ranking_algorithm(1).unwrap();
        tx.squash().unwrap();
    }
    assert_eq!(state.get_ultra_veto_enabled().unwrap(), 0);
    assert_eq!(state.get_ultra_tx_ranking_algorithm().unwrap(), 1);
}

#[test]
fn ultra_global_property_codec_and_v8_snapshot_roundtrip_preserve_fields_without_shift() {
    let gp = sample_global_property();

    for veto in [0u8, 1u8] {
        let mut w = BinWriter::new();
        encode_ultra_global_property_row(&gp, veto, &mut w).unwrap();
        let ultra_bytes = w.into_bytes();

        let mut spring_w = BinWriter::new();
        gp.encode(&mut spring_w);
        assert_eq!(
            ultra_bytes.len(),
            spring_w.as_slice().len() + 1,
            "Ultra global_property_object must be exactly 1 byte larger than Spring"
        );

        let mut r = BinReader::new(&ultra_bytes);
        let (decoded, decoded_veto) = decode_ultra_global_property_row(&mut r).unwrap();
        assert_eq!(r.remaining(), 0);
        assert_eq!(decoded, gp);
        assert_eq!(decoded_veto, veto);
    }

    // Full ChainState export -> load_from_v8_snapshot_for_profile(UltraV1) round-trip.
    let mut src = ChainState::new_in_memory(ReversibleLimits::default());
    src.put_protocol_profile(ProtocolProfile::UltraV1).unwrap();
    src.put_ultra_veto_enabled(0).unwrap();
    src.put_global_property(&gp).unwrap();
    src.put_protocol_state(&ProtocolStateRow::default())
        .unwrap();
    src.put_dynamic_global_property(&DynamicGlobalPropertyRow {
        global_action_sequence: 77,
    })
    .unwrap();
    src.put_resource_limits_state(&ResourceLimitsStateRow::default())
        .unwrap();
    src.put_resource_limits_config(&ResourceLimitsConfigRow::default())
        .unwrap();
    let bs = BlockStateDataV8 {
        legacy: None,
        savanna: Some(BlockStateV8::default()),
    };
    let mut bs_w = BinWriter::new();
    bs.encode(&mut bs_w);
    src.put_slot_slice(StorageSlot::BlockState, &SINGLETON_KEY, bs_w.into_bytes())
        .unwrap();

    let mut snap_bytes = Vec::new();
    src.export_to_v8_snapshot_writer_for_profile(&mut snap_bytes, ProtocolProfile::UltraV1)
        .expect("export Ultra v8 snapshot");

    let mut dst = ChainState::new_in_memory(ReversibleLimits::default());
    dst.load_from_v8_snapshot_for_profile(
        snap_bytes.as_slice(),
        SnapshotLoadOptions::default(),
        ProtocolProfile::UltraV1,
    )
    .expect("load Ultra v8 snapshot");

    assert_eq!(
        dst.get_protocol_profile().unwrap(),
        Some(ProtocolProfile::UltraV1)
    );
    assert_eq!(dst.get_ultra_veto_enabled().unwrap(), 0);
    let loaded_gp = dst.get_global_property().unwrap().expect("global_property");
    assert_eq!(loaded_gp, gp);
    assert_eq!(loaded_gp.chain_id, [0xAB; 32]);
    assert_eq!(loaded_gp.configuration.max_transaction_lifetime, 3_600);
    assert_eq!(loaded_gp.wasm_configuration.max_call_depth, 251);
}

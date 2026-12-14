//! PR 1 snapshot tests for `ProtocolProfile::UltraV1`:
//! - Profile-aware `GlobalProperty` v8 decode/encode (`ultra_veto_enabled` at offset 48, zero 1-byte shift)
//! - `compare_snapshots_for_profile(..., UltraV1)` detects `ultra_veto_enabled` diffs cleanly
//! - Generic Spring trailing-byte snapshot tests remain unaffected

use antelope_primitives::ProtocolProfile;
use antelope_snapshot::{
    CompareOptions, SnapshotWriter, compare_snapshots, compare_snapshots_for_profile,
    decode_global_property_chain_id_for_profile,
};
use antelope_state::types::{
    BlockStateDataV8, BlockStateV8, ChainConfig, DynamicGlobalPropertyRow, GlobalPropertyRow,
    ProducerAuthoritySchedule, ProtocolStateRow, ResourceLimitsConfigRow, ResourceLimitsStateRow,
    WasmConfig,
};
use hyperion_snapshot::BinWriter;

fn sample_gp() -> GlobalPropertyRow {
    GlobalPropertyRow {
        proposed_schedule_block_num: None,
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
        chain_id: [0x7F; 32],
        wasm_configuration: WasmConfig::default(),
    }
}

fn build_minimal_ultra_v8_snapshot(gp: &GlobalPropertyRow, ultra_veto_enabled: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut w = SnapshotWriter::new(&mut out).expect("writer");
    let bs = BlockStateDataV8 {
        legacy: None,
        savanna: Some(BlockStateV8::default()),
    };
    w.write_block_state(&bs, &[]).unwrap();
    w.write_ultra_global_property(gp, ultra_veto_enabled, &[])
        .unwrap();
    w.write_protocol_state(&ProtocolStateRow::default(), &[])
        .unwrap();
    w.write_dynamic_global_property(&DynamicGlobalPropertyRow::default(), &[])
        .unwrap();
    w.write_resource_limits_state(&ResourceLimitsStateRow::default(), &[])
        .unwrap();
    w.write_resource_limits_config(&ResourceLimitsConfigRow::default(), &[])
        .unwrap();
    w.finish().unwrap();
    out
}

#[test]
fn ultra_global_property_chain_id_and_comparator_preserve_layout_without_shift() {
    let gp = sample_gp();

    let mut raw_ultra = BinWriter::new();
    antelope_state::encode_ultra_global_property_row(&gp, 1, &mut raw_ultra).unwrap();
    let decoded_cid =
        decode_global_property_chain_id_for_profile(ProtocolProfile::UltraV1, raw_ultra.as_slice())
            .expect("decode ultra chain_id");
    assert_eq!(decoded_cid.as_bytes(), &gp.chain_id);

    let snap_veto_1 = build_minimal_ultra_v8_snapshot(&gp, 1);
    let snap_veto_1_b = build_minimal_ultra_v8_snapshot(&gp, 1);
    let snap_veto_0 = build_minimal_ultra_v8_snapshot(&gp, 0);

    let eq_report = compare_snapshots_for_profile(
        snap_veto_1.as_slice(),
        snap_veto_1_b.as_slice(),
        CompareOptions::default(),
        ProtocolProfile::UltraV1,
    )
    .expect("compare identical ultra snapshots");
    assert!(
        eq_report
            .diffs
            .iter()
            .all(|d| d.section != antelope_snapshot::SnapshotSection::GlobalProperty),
        "identical Ultra GlobalProperty must match cleanly"
    );

    let diff_report = compare_snapshots_for_profile(
        snap_veto_1.as_slice(),
        snap_veto_0.as_slice(),
        CompareOptions::default(),
        ProtocolProfile::UltraV1,
    )
    .expect("compare ultra snapshots with different ultra_veto_enabled");
    let gp_diff = diff_report
        .diffs
        .iter()
        .find(|d| d.section == antelope_snapshot::SnapshotSection::GlobalProperty)
        .expect("ultra_veto_enabled mismatch must be reported");
    assert!(
        gp_diff.first_mismatch.contains("ultra_veto_enabled"),
        "expected ultra_veto_enabled diff message, got: {}",
        gp_diff.first_mismatch
    );

    // Generic Spring trailing-byte comparison still tolerates arbitrary trailing bytes on Spring.
    let mut spring_a = Vec::new();
    {
        let mut w = SnapshotWriter::new(&mut spring_a).unwrap();
        let bs = BlockStateDataV8 {
            legacy: None,
            savanna: Some(BlockStateV8::default()),
        };
        w.write_block_state(&bs, &[]).unwrap();
        w.write_global_property(&gp, &[0x01]).unwrap();
        w.finish().unwrap();
    }
    let spring_report = compare_snapshots(
        spring_a.as_slice(),
        spring_a.as_slice(),
        CompareOptions::default(),
    )
    .expect("generic Spring trailing-byte compare must still work");
    assert!(
        spring_report
            .diffs
            .iter()
            .all(|d| d.section != antelope_snapshot::SnapshotSection::GlobalProperty)
    );
}

//! Integration test validating all public `specs/*.toml` consensus specifications.

use std::path::PathBuf;

use antelope_primitives::{BlockSlot, ChainSpec};

fn specs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("specs")
}

#[test]
fn parses_all_public_chain_specs() {
    let dir = specs_dir();

    let expected = [
        (
            "vaulta.toml",
            "aca376f206b8fc25a6ed44dbdc66547c36c6c33e3a119ffbeaef943642f0e906",
            500u64,
            12u32,
        ),
        (
            "telos.toml",
            "4667b205c6838ef70ff7988f6e8257e8be0e1284a2f59699054a018f743b1d11",
            500u64,
            12u32,
        ),
        (
            "jungle4.toml",
            "73e4385a2708e6d7048834fbc1079f2fabb17b3c125b146af438971e90716c4d",
            500u64,
            12u32,
        ),
        (
            "alcor-testnet.toml",
            "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb",
            200u64,
            30u32,
        ),
    ];

    for (filename, chain_id, interval_ms, blocks_per_round) in expected {
        let path = dir.join(filename);
        let spec = ChainSpec::from_toml_file(&path)
            .unwrap_or_else(|err| panic!("failed to parse {}: {err}", path.display()));
        assert_eq!(spec.network.chain_id.to_string(), chain_id, "{filename}");
        assert_eq!(spec.timing.block_interval_ms, interval_ms, "{filename}");
        assert_eq!(spec.timing.blocks_per_round, blocks_per_round, "{filename}");

        // Sanity-check slot round-trip under each chain's timing spec.
        let slot = BlockSlot(12_345);
        let ts_ms = spec.timing.slot_to_timestamp_ms(slot).expect("slot -> ms");
        assert_eq!(
            spec.timing.timestamp_ms_to_slot(ts_ms).expect("ms -> slot"),
            slot
        );
    }

    let alcor = ChainSpec::from_toml_file(dir.join("alcor-testnet.toml")).expect("alcor spec");
    assert!(
        !alcor.extensions.custom_features.is_empty(),
        "alcor-testnet should declare fork extensions"
    );
}

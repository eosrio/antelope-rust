//! Phase 1 Track 2 Proof Suite: Byte-Identical 25-Section Spring v8 Snapshot Writer & Round-Trip.
//!
//! Verifies:
//! 1. Full 25-section typed decode -> re-encode round-trip produces byte-for-byte identical output
//!    (including Savanna `BlockStateV8`, all 6 chunked contract table sections, K1/R1/WebAuthn
//!    `Authority`, raw IEEE-754 `-0.0` vs `+0.0`, Ultra-style 1-byte `global_property_object`
//!    trailing extension, and Ultra-style unknown fork section pass-through).
//! 2. `SnapshotWriter` buffered & gzip modes and `SeekableSnapshotWriter` `O(1)`-RAM seek-patching.
//! 3. Explicit rejection of snapshot version <= 7 (Spring 1.0.0 v7) and strict fork/section guards.
//! 4. End-to-end `antelope-snapshot-diff --roundtrip` CLI exit codes, `--json`, and `--output`.

use std::io::Cursor;
use std::process::Command;

use antelope_primitives::Name;
use antelope_snapshot::{
    CompareOptions, RoundTripOptions, RoundTripReport, SeekableSnapshotWriter, SnapshotError,
    SnapshotSection, SnapshotSource, SnapshotVersion, SnapshotWriter, compare_snapshots,
    roundtrip_snapshot, roundtrip_snapshot_to_writer,
};
use flate2::Compression;
use hyperion_snapshot::types::{
    AccountMetadataRow, AccountRamCorrectionRow, AccountRow, ActivatedProtocolFeature, Authority,
    BlockHeader, BlockRef, BlockStateDataV8, BlockStateV8, BlockSummaryRow, ChainConfig, CodeRow,
    DynamicGlobalPropertyRow, ElasticLimitParameters, FinalityCore, FinalizerAuthority,
    FinalizerPolicy, GeneratedTransactionRow, GlobalPropertyRow, IncrementalMerkleTree, Index64Row,
    Index128Row, Index256Row, IndexDoubleRow, IndexLongDoubleRow, KeyValueRow, KeyWeight,
    PermissionLevel, PermissionLevelWeight, PermissionLinkRow, PermissionRow, ProtocolStateRow,
    PublicKey, QcLink, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow,
    ResourceUsageRow, SectionData, TableIdRow, TransactionRow, UsageAccumulator, ValidState,
    WaitWeight, WasmConfig,
};
use hyperion_snapshot::{BinWriter, SnapshotBuilder};

fn name_u64(s: &str) -> u64 {
    s.parse::<Name>().expect("valid EOSIO name").as_u64()
}

fn build_full_25_section_snapshot(
    gp_trailing: &[u8],
    unknown_section: Option<(&str, u64, &[u8])>,
) -> Vec<u8> {
    let eosio = name_u64("eosio");
    let eosio_token = name_u64("eosio.token");
    let alice = name_u64("alice");
    let bob = name_u64("bob");
    let active = name_u64("active");
    let owner = name_u64("owner");
    let accounts_tbl = name_u64("accounts");
    let orders_tbl = name_u64("orders");
    let transfer = name_u64("transfer");

    let mut block_id = [0x44u8; 32];
    block_id[..4].copy_from_slice(&123_456u32.to_be_bytes());

    let fin_policy = FinalizerPolicy {
        generation: 3,
        threshold: 2,
        finalizers: vec![FinalizerAuthority {
            description: "fin-one".to_owned(),
            weight: 2,
            public_key: [0x5au8; 96],
        }],
    };

    let mut writer = SnapshotWriter::new(Vec::new()).expect("init writer");

    let block_state = BlockStateDataV8 {
        legacy: None,
        savanna: Some(BlockStateV8 {
            block_id,
            header: BlockHeader {
                timestamp: 999_000,
                producer: eosio,
                confirmed: 0,
                previous: [0x12u8; 32],
                transaction_mroot: [0x34u8; 32],
                action_mroot: [0x56u8; 32],
                schedule_version: 2,
                new_producers: None,
                header_extensions: Vec::new(),
            },
            activated_protocol_features: Some(vec![[0x77u8; 32]]),
            core: FinalityCore {
                links: vec![QcLink {
                    source_block_num: 123_455,
                    target_block_num: 123_454,
                    is_link_strong: true,
                }],
                refs: vec![BlockRef {
                    block_id,
                    timestamp: 999_000,
                    finality_digest: [0x88u8; 32],
                    active_policy_generation: 3,
                    pending_policy_generation: 3,
                }],
                genesis_timestamp: 1_000,
            },
            active_finalizer_policy: Some(fin_policy.clone()),
            active_proposer_policy: None,
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: None,
            proposed_finalizer_policies: vec![(123_400, Some(fin_policy.clone()))],
            pending_finalizer_policy: None,
            latest_qc_claim_block_active_finalizer_policy: Some(fin_policy),
            finalizer_policy_generation: 3,
            last_pending_finalizer_policy_digest: [0x99u8; 32],
            last_pending_finalizer_policy_start_timestamp: 990_000,
            valid: Some(ValidState {
                validation_tree: IncrementalMerkleTree {
                    mask: 0b11,
                    trees: vec![[0xaau8; 32], [0xbbu8; 32]],
                },
                validation_mroots: vec![[0xccu8; 32]],
            }),
        }),
    };
    writer.write_block_state(&block_state, &[]).unwrap();

    writer
        .write_section_buffered(&SectionData::Account(vec![
            AccountRow {
                name: eosio,
                creation_date: 100,
                abi: b"eosio-abi".to_vec(),
            },
            AccountRow {
                name: alice,
                creation_date: 200,
                abi: Vec::new(),
            },
        ]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::AccountMetadata(vec![AccountMetadataRow {
            name: eosio,
            recv_sequence: 10,
            auth_sequence: 20,
            code_sequence: 1,
            abi_sequence: 1,
            code_hash: [0xc1u8; 32],
            last_code_update: 500_000,
            flags: 1,
            vm_type: 0,
            vm_version: 0,
        }]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::AccountRamCorrection(vec![
            AccountRamCorrectionRow {
                name: alice,
                ram_correction: 4096,
            },
        ]))
        .unwrap();

    let gp = GlobalPropertyRow {
        proposed_schedule_block_num: Some(123_450),
        proposed_schedule: Default::default(),
        configuration: ChainConfig {
            max_block_net_usage: 1_048_576,
            target_block_net_usage_pct: 1000,
            max_transaction_net_usage: 524_288,
            base_per_transaction_net_usage: 12,
            net_usage_leeway: 500,
            context_free_discount_net_usage_num: 20,
            context_free_discount_net_usage_den: 100,
            max_block_cpu_usage: 200_000,
            target_block_cpu_usage_pct: 1000,
            max_transaction_cpu_usage: 150_000,
            min_transaction_cpu_usage: 100,
            max_transaction_lifetime: 3600,
            deferred_trx_expiration_window: 600,
            max_transaction_delay: 3_888_000,
            max_inline_action_size: 524_288,
            max_inline_action_depth: 6,
            max_authority_depth: 6,
            max_action_return_value_size: 256,
        },
        chain_id: [0x42u8; 32],
        wasm_configuration: WasmConfig {
            max_mutable_global_bytes: 1024,
            max_table_elements: 1024,
            max_section_elements: 8192,
            max_linear_memory_init: 65_536,
            max_func_local_bytes: 8192,
            max_nested_structures: 1024,
            max_symbol_bytes: 8192,
            max_module_bytes: 20_971_520,
            max_code_bytes: 20_971_520,
            max_pages: 528,
            max_call_depth: 251,
        },
    };
    writer.write_global_property(&gp, gp_trailing).unwrap();

    writer
        .write_protocol_state(
            &ProtocolStateRow {
                activated_protocol_features: vec![ActivatedProtocolFeature {
                    feature_digest: [0xd1u8; 32],
                    activation_block_num: 1,
                }],
                preactivated_protocol_features: vec![[0xd2u8; 32]],
                whitelisted_intrinsics: vec!["env.eosio_assert".to_owned()],
                num_supported_key_types: 3,
            },
            &[],
        )
        .unwrap();

    writer
        .write_dynamic_global_property(
            &DynamicGlobalPropertyRow {
                global_action_sequence: 9_876_543,
            },
            &[],
        )
        .unwrap();

    let mut slot_id = [0xaau8; 32];
    slot_id[..4].copy_from_slice(&123_456u32.to_be_bytes());
    writer
        .write_section_buffered(&SectionData::BlockSummary(vec![
            BlockSummaryRow {
                block_id: [0u8; 32],
            },
            BlockSummaryRow { block_id: slot_id },
        ]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::Transaction(vec![TransactionRow {
            expiration: 1_800_000_000,
            trx_id: [0xe1u8; 32],
        }]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::GeneratedTransaction(vec![
            GeneratedTransactionRow {
                trx_id: [0xf1u8; 32],
                sender: alice,
                sender_id: 777,
                payer: alice,
                delay_until: 500_000,
                expiration: 900_000,
                published: 400_000,
                packed_trx: b"deferred-tx".to_vec(),
            },
        ]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::TableId(vec![
            TableIdRow {
                code: eosio_token,
                scope: alice,
                table: accounts_tbl,
                payer: alice,
                count: 2,
            },
            TableIdRow {
                code: eosio,
                scope: eosio,
                table: orders_tbl,
                payer: eosio,
                count: 1,
            },
        ]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::Code(vec![CodeRow {
            code_hash: [0xc1u8; 32],
            code: b"\0asm\x01\x00\x00\x00".to_vec(),
            code_ref_count: 1,
            first_block_used: 99,
            vm_type: 0,
            vm_version: 0,
        }]))
        .unwrap();

    if let Some((name, rows, raw)) = unknown_section {
        writer
            .write_section_buffered(&SectionData::Unknown {
                name: name.to_owned(),
                rows,
                raw: raw.to_vec(),
            })
            .unwrap();
    }

    writer
        .write_section_buffered(&SectionData::KeyValue(vec![
            KeyValueRow {
                table_id: 0,
                primary_key: 1,
                payer: alice,
                value: vec![10, 20, 30],
            },
            KeyValueRow {
                table_id: 0,
                primary_key: 2,
                payer: bob,
                value: vec![40, 50],
            },
            KeyValueRow {
                table_id: 1,
                primary_key: 99,
                payer: eosio,
                value: vec![60],
            },
        ]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::Index64(vec![Index64Row {
            table_id: 0,
            primary_key: 1,
            payer: alice,
            secondary_key: 42,
        }]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::Index128(vec![Index128Row {
            table_id: 0,
            primary_key: 1,
            payer: alice,
            secondary_key: 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
        }]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::Index256(vec![Index256Row {
            table_id: 1,
            primary_key: 99,
            payer: eosio,
            secondary_key: [11, 22],
        }]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::IndexDouble(vec![
            IndexDoubleRow {
                table_id: 0,
                primary_key: 1,
                payer: alice,
                secondary_key_bits: 0x0000_0000_0000_0000, // +0.0
            },
            IndexDoubleRow {
                table_id: 0,
                primary_key: 2,
                payer: alice,
                secondary_key_bits: 0x8000_0000_0000_0000, // -0.0
            },
        ]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::IndexLongDouble(vec![IndexLongDoubleRow {
            table_id: 1,
            primary_key: 99,
            payer: eosio,
            secondary_key_bits: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80], // -0.0 quad
        }]))
        .unwrap();

    // Exercise ALL 3 PublicKey variants (K1, R1, WebAuthn) inside typed Authority!
    let rich_auth = Authority {
        threshold: 2,
        keys: vec![
            KeyWeight {
                key: PublicKey::K1([0x02u8; 33]),
                weight: 1,
            },
            KeyWeight {
                key: PublicKey::R1([0x03u8; 33]),
                weight: 1,
            },
            KeyWeight {
                key: PublicKey::WebAuthn {
                    point: [0x02u8; 33],
                    user_presence: 1,
                    rpid: "example.org".to_owned(),
                },
                weight: 1,
            },
        ],
        accounts: vec![PermissionLevelWeight {
            permission: PermissionLevel {
                actor: eosio,
                permission: active,
            },
            weight: 1,
        }],
        waits: vec![WaitWeight {
            wait_sec: 60,
            weight: 1,
        }],
    };
    writer
        .write_section_buffered(&SectionData::Permission(vec![
            PermissionRow {
                parent: 0,
                owner: 0,
                name: 0,
                last_updated: 0,
                last_used: 0,
                auth: Authority::default(),
            },
            PermissionRow {
                parent: owner,
                owner: alice,
                name: active,
                last_updated: 1_000_000,
                last_used: 2_000_000,
                auth: rich_auth,
            },
        ]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::PermissionLink(vec![PermissionLinkRow {
            account: alice,
            code: eosio_token,
            message_type: transfer,
            required_permission: active,
        }]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::ResourceLimits(vec![ResourceLimitsRow {
            owner: alice,
            net_weight: 10_000,
            cpu_weight: 20_000,
            ram_bytes: 65_536,
        }]))
        .unwrap();

    writer
        .write_section_buffered(&SectionData::ResourceUsage(vec![ResourceUsageRow {
            owner: alice,
            net_usage: UsageAccumulator {
                last_ordinal: 100,
                value_ex: 500,
                consumed: 250,
            },
            cpu_usage: UsageAccumulator {
                last_ordinal: 100,
                value_ex: 900,
                consumed: 450,
            },
            ram_usage: 4_096,
        }]))
        .unwrap();

    writer
        .write_resource_limits_state(
            &ResourceLimitsStateRow {
                average_block_net_usage: UsageAccumulator::default(),
                average_block_cpu_usage: UsageAccumulator::default(),
                pending_net_usage: 0,
                pending_cpu_usage: 0,
                total_net_weight: 10_000,
                total_cpu_weight: 20_000,
                total_ram_bytes: 65_536,
                virtual_net_limit: 1_048_576,
                virtual_cpu_limit: 200_000,
            },
            &[],
        )
        .unwrap();

    writer
        .write_resource_limits_config(
            &ResourceLimitsConfigRow {
                cpu_limit_parameters: ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 120,
                    max_multiplier: 1000,
                    contract_rate: Ratio {
                        numerator: 99,
                        denominator: 100,
                    },
                    expand_rate: Ratio {
                        numerator: 1000,
                        denominator: 999,
                    },
                },
                net_limit_parameters: ElasticLimitParameters::default(),
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            },
            &[],
        )
        .unwrap();

    let (bytes, summary) = writer.finish().expect("finish writer");
    assert_eq!(summary.version, SnapshotVersion::V8);
    assert_eq!(summary.uncompressed_bytes, bytes.len() as u64);
    bytes
}

#[test]
fn roundtrips_all_25_sections_plus_fork_extensions_byte_identically() {
    let raw = build_full_25_section_snapshot(
        &[0x01],
        Some((
            "eosio::chain::account_free_actions_object",
            3,
            b"ultra-ext-data",
        )),
    );

    // 1. Raw byte-for-byte typed round-trip
    let (reencoded, report) = roundtrip_snapshot_to_writer(
        SnapshotSource::Bytes(&raw),
        Vec::new(),
        RoundTripOptions {
            require_all_25_sections: true,
            ..RoundTripOptions::default()
        },
    )
    .expect("roundtrip raw");

    assert!(report.byte_identical);
    assert_eq!(report.version, SnapshotVersion::V8);
    assert_eq!(report.block_num, 123_456);
    assert_eq!(report.standard_sections_roundtripped, 25);
    assert_eq!(report.unknown_sections_passthrough, 1);
    assert_eq!(report.input_uncompressed_bytes, raw.len() as u64);
    assert_eq!(report.output_uncompressed_bytes, raw.len() as u64);
    assert_eq!(
        report.input_uncompressed_sha256,
        report.output_uncompressed_sha256
    );
    assert_eq!(reencoded, raw, "re-encoded snapshot bytes must match 100%");
    assert!(report.sections.iter().all(|s| s.byte_identical));

    // Verify GlobalProperty trailing byte notice & unknown passthrough flags.
    let gp = report
        .sections
        .iter()
        .find(|s| s.kind == Some(SnapshotSection::GlobalProperty))
        .expect("gp section");
    assert_eq!(gp.trailing_bytes, 1);
    assert!(gp.typed_roundtrip);

    let unk = report
        .sections
        .iter()
        .find(|s| s.kind.is_none())
        .expect("unknown section");
    assert_eq!(unk.name, "eosio::chain::account_free_actions_object");
    assert!(!unk.typed_roundtrip);

    // 2. Zstd-compressed input -> gzip-compressed output round-trip!
    let zst = ruzstd::encoding::compress_to_vec(
        raw.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let gz_writer = flate2::write::GzEncoder::new(Vec::new(), Compression::fast());
    let (gz_done, zst_report) = roundtrip_snapshot_to_writer(
        SnapshotSource::Bytes(&zst),
        gz_writer,
        RoundTripOptions::default(),
    )
    .expect("roundtrip zst -> gz");
    let gz_bytes = gz_done.finish().expect("finish gzip");
    assert!(zst_report.byte_identical);
    assert_eq!(
        zst_report.output_uncompressed_sha256,
        report.input_uncompressed_sha256
    );

    // Reading back the gzip-compressed re-encoded snapshot via compare_snapshots gives 0 diffs!
    let cmp = compare_snapshots(
        SnapshotSource::Bytes(&raw),
        SnapshotSource::Bytes(&gz_bytes),
        CompareOptions {
            require_all_25_sections: true,
            compute_raw_sha256: true,
            ..CompareOptions::default()
        },
    )
    .expect("compare raw vs re-encoded gz");
    assert!(cmp.is_equivalent());
    assert_eq!(cmp.reference_integrity_hash, cmp.candidate_integrity_hash);
}

#[test]
fn seekable_snapshot_writer_patches_headers_and_roundtrips_cleanly() {
    let alice = name_u64("alice");
    let tbl = name_u64("accounts");
    let mut sw = SeekableSnapshotWriter::new(Cursor::new(Vec::new())).expect("seekable init");

    {
        let mut s = sw
            .begin_section(SnapshotSection::Account.section_name())
            .unwrap();
        s.write_account_row(&AccountRow {
            name: alice,
            creation_date: 42,
            abi: b"abi".to_vec(),
        })
        .unwrap();
        let (rows, bytes) = s.finish().unwrap();
        assert_eq!(rows, 1);
        assert!(bytes > 0);
    }
    {
        let mut s = sw
            .begin_section(SnapshotSection::TableId.section_name())
            .unwrap();
        s.write_table_id_row(&TableIdRow {
            code: alice,
            scope: alice,
            table: tbl,
            payer: alice,
            count: 1,
        })
        .unwrap();
        s.finish().unwrap();
    }
    {
        let mut s = sw
            .begin_section(SnapshotSection::KeyValue.section_name())
            .unwrap();
        s.begin_contract_chunk(0, 1).unwrap();
        s.write_key_value_row(&KeyValueRow {
            table_id: 0,
            primary_key: 7,
            payer: alice,
            value: vec![1, 2, 3],
        })
        .unwrap();
        let (rows, _) = s.finish().unwrap();
        assert_eq!(rows, 3); // 2 chunk header rows + 1 data row
    }

    let (cursor, section_count) = sw.finish().expect("finish seekable");
    assert_eq!(section_count, 4); // header + 3 sections
    let bytes = cursor.into_inner();

    let (reencoded, report) = roundtrip_snapshot_to_writer(
        SnapshotSource::Bytes(&bytes),
        Vec::new(),
        RoundTripOptions::default(),
    )
    .expect("roundtrip seekable output");
    assert!(report.byte_identical);
    assert_eq!(reencoded, bytes);
}

#[test]
fn roundtrip_rejects_v7_and_legacy_and_enforces_strict_options() {
    for bad_ver in [0u32, 1, 2, 6, 7, 9] {
        let bad_snap = SnapshotBuilder::with_version(bad_ver).finish();
        let err = roundtrip_snapshot(
            SnapshotSource::Bytes(&bad_snap),
            RoundTripOptions::default(),
        )
        .expect_err("non-v8 must be rejected");
        assert!(matches!(
            err,
            SnapshotError::UnsupportedVersion { found, .. } if found == bad_ver
        ));
    }

    // Snapshot with trailing GP byte & unknown fork section
    let fork_snap = build_full_25_section_snapshot(
        &[0x01],
        Some(("eosio::chain::account_free_actions_object", 1, b"x")),
    );
    assert!(matches!(
        roundtrip_snapshot(
            SnapshotSource::Bytes(&fork_snap),
            RoundTripOptions {
                allow_trailing_bytes: false,
                ..RoundTripOptions::default()
            }
        ),
        Err(SnapshotError::MalformedSection { .. })
    ));
    assert!(matches!(
        roundtrip_snapshot(
            SnapshotSource::Bytes(&fork_snap),
            RoundTripOptions {
                allow_unknown_sections: false,
                ..RoundTripOptions::default()
            }
        ),
        Err(SnapshotError::MalformedSection { .. })
    ));

    // Partial snapshot fails require_all_25_sections
    let mut partial = SnapshotBuilder::v8();
    let mut w = BinWriter::new();
    DynamicGlobalPropertyRow {
        global_action_sequence: 1,
    }
    .encode(&mut w);
    partial.push_raw_section(
        SnapshotSection::DynamicGlobalProperty.section_name(),
        1,
        w.as_slice(),
    );
    let partial_bytes = partial.finish();
    assert!(matches!(
        roundtrip_snapshot(
            SnapshotSource::Bytes(&partial_bytes),
            RoundTripOptions {
                require_all_25_sections: true,
                ..RoundTripOptions::default()
            }
        ),
        Err(SnapshotError::MissingSection(_))
    ));
}

#[test]
fn cli_roundtrip_flag_verifies_zst_writes_identical_bin_and_rejects_v7() {
    let raw = build_full_25_section_snapshot(&[], None);
    let zst = ruzstd::encoding::compress_to_vec(
        raw.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let v7 = SnapshotBuilder::with_version(7).finish();

    let dir = std::env::temp_dir().join(format!(
        "antelope-snapshot-roundtrip-cli-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let zst_path = dir.join("input.bin.zst");
    let out_bin_path = dir.join("output.bin");
    let v7_path = dir.join("v7.bin");
    std::fs::write(&zst_path, &zst).unwrap();
    std::fs::write(&v7_path, &v7).unwrap();

    let bin = env!("CARGO_BIN_EXE_antelope-snapshot-diff");

    // 1. --roundtrip + --output + --json + --require-all-25 => exit 0 + exact raw match!
    let out = Command::new(bin)
        .args([
            "--roundtrip",
            zst_path.to_str().unwrap(),
            "--output",
            out_bin_path.to_str().unwrap(),
            "--require-all-25",
            "--json",
        ])
        .output()
        .expect("run --roundtrip");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: RoundTripReport =
        serde_json::from_slice(&out.stdout).expect("valid JSON RoundTripReport");
    assert!(parsed.byte_identical);
    assert_eq!(parsed.standard_sections_roundtripped, 25);
    assert_eq!(std::fs::read(&out_bin_path).unwrap(), raw);

    // 2. --roundtrip on Spring 1.0.0 v7 => exit 2!
    let out_v7 = Command::new(bin)
        .args(["--roundtrip", v7_path.to_str().unwrap()])
        .output()
        .expect("run --roundtrip v7");
    assert_eq!(out_v7.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out_v7.stderr).contains("v7"));

    let _ = std::fs::remove_dir_all(&dir);
}

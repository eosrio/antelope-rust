//! Phase 0 Package #6 Proof Suite for the Layer 5 Canonical Logical v8 Snapshot Comparator:
//! 1. Explicit rejection of snapshot versions <= 7 (especially Spring 1.0.0 v7) and > 8.
//! 2. Zero false positives under full `by_id`, `table_id`, chunking, and `first_block_used`
//!    scrambling (both raw `.bin` and `.bin.zst`), plus `--strict-code-meta` toggle proof.
//! 3. 24 / 24 post-header section 1-bit perturbation proof (explicitly covering all 6
//!    SHiP-omitted tables + IEEE-754 `-0.0` vs `+0.0` + `table_id.payer`/`count` + `code`).
//! 4. Graceful handling & exact diffing of fork-specific unknown sections (e.g. Ultra's
//!    `account_free_actions_object`) and trailing extension bytes (e.g. Ultra's 1-byte
//!    `global_property_object` extension).
//! 5. Structural negative cases: missing sections, missing/extra rows, duplicate-key
//!    multiplicity (`LtHash256` non-cancellation), and CLI binary smoke test.

use antelope_primitives::Name;
use antelope_snapshot::{
    CompareOptions, LogicalNormalizationOptions, LogicalSnapshotComparator, OwnedSnapshotSource,
    RowDiffKind, SnapshotError, SnapshotSection, SnapshotSource, V8SnapshotComparator,
    compare_snapshots,
};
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

/// Complete 24 post-header sections (+ `chain_snapshot_header` = all 25 Spring v8 sections)
/// populated with rich, realistic multi-row records across every consensus table.
#[derive(Clone)]
struct FullV8Fixture {
    block_state: BlockStateDataV8,
    accounts: Vec<AccountRow>,
    account_metadata: Vec<AccountMetadataRow>,
    account_ram_correction: Vec<AccountRamCorrectionRow>,
    global_property: GlobalPropertyRow,
    protocol_state: ProtocolStateRow,
    dynamic_global_property: DynamicGlobalPropertyRow,
    block_summary: Vec<BlockSummaryRow>,
    transactions: Vec<TransactionRow>,
    generated_transactions: Vec<GeneratedTransactionRow>,
    table_ids: Vec<TableIdRow>,
    codes: Vec<CodeRow>,
    key_values: Vec<KeyValueRow>,
    index64: Vec<Index64Row>,
    index128: Vec<Index128Row>,
    index256: Vec<Index256Row>,
    index_double: Vec<IndexDoubleRow>,
    index_long_double: Vec<IndexLongDoubleRow>,
    permissions: Vec<PermissionRow>,
    permission_links: Vec<PermissionLinkRow>,
    resource_limits: Vec<ResourceLimitsRow>,
    resource_usage: Vec<ResourceUsageRow>,
    resource_limits_state: ResourceLimitsStateRow,
    resource_limits_config: ResourceLimitsConfigRow,
}

impl FullV8Fixture {
    fn sample() -> Self {
        let eosio = name_u64("eosio");
        let eosio_token = name_u64("eosio.token");
        let alice = name_u64("alice");
        let bob = name_u64("bob");
        let active = name_u64("active");
        let owner = name_u64("owner");
        let accounts_tbl = name_u64("accounts");
        let stat_tbl = name_u64("stat");
        let orders_tbl = name_u64("orders");
        let transfer = name_u64("transfer");

        let mut head_block_id = [0x11u8; 32];
        head_block_id[..4].copy_from_slice(&42_000u32.to_be_bytes());

        let fin_policy = FinalizerPolicy {
            generation: 7,
            threshold: 2,
            finalizers: vec![
                FinalizerAuthority {
                    description: "fin-alpha".to_owned(),
                    weight: 1,
                    public_key: [0x22u8; 96],
                },
                FinalizerAuthority {
                    description: "fin-beta".to_owned(),
                    weight: 2,
                    public_key: [0x33u8; 96],
                },
            ],
        };

        let block_state = BlockStateDataV8 {
            legacy: None,
            savanna: Some(BlockStateV8 {
                block_id: head_block_id,
                header: BlockHeader {
                    timestamp: 123_456,
                    producer: eosio,
                    confirmed: 0,
                    previous: [0x10u8; 32],
                    transaction_mroot: [0x20u8; 32],
                    action_mroot: [0x30u8; 32],
                    schedule_version: 5,
                    new_producers: None,
                    header_extensions: Vec::new(),
                },
                activated_protocol_features: Some(vec![[0x44u8; 32]]),
                core: FinalityCore {
                    links: vec![QcLink {
                        source_block_num: 41_999,
                        target_block_num: 41_998,
                        is_link_strong: true,
                    }],
                    refs: vec![BlockRef {
                        block_id: head_block_id,
                        timestamp: 123_456,
                        finality_digest: [0x55u8; 32],
                        active_policy_generation: 7,
                        pending_policy_generation: 7,
                    }],
                    genesis_timestamp: 1_000,
                },
                active_finalizer_policy: Some(fin_policy.clone()),
                active_proposer_policy: None,
                latest_proposed_proposer_policy: None,
                latest_pending_proposer_policy: None,
                proposed_finalizer_policies: vec![(41_900, Some(fin_policy.clone()))],
                pending_finalizer_policy: None,
                latest_qc_claim_block_active_finalizer_policy: Some(fin_policy),
                finalizer_policy_generation: 7,
                last_pending_finalizer_policy_digest: [0x66u8; 32],
                last_pending_finalizer_policy_start_timestamp: 120_000,
                valid: Some(ValidState {
                    validation_tree: IncrementalMerkleTree {
                        mask: 0b101,
                        trees: vec![[0x77u8; 32], [0x88u8; 32]],
                    },
                    validation_mroots: vec![[0x99u8; 32]],
                }),
            }),
        };

        let mut summary_slot_10 = [0xa1u8; 32];
        summary_slot_10[..4].copy_from_slice(&10u32.to_be_bytes());
        let mut summary_slot_42 = [0xb2u8; 32];
        summary_slot_42[..4].copy_from_slice(&42u32.to_be_bytes());

        let sample_auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: PublicKey::K1([0x02u8; 33]),
                weight: 1,
            }],
            accounts: vec![PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: eosio,
                    permission: active,
                },
                weight: 1,
            }],
            waits: vec![WaitWeight {
                wait_sec: 10,
                weight: 1,
            }],
        };

        Self {
            block_state,
            accounts: vec![
                AccountRow {
                    name: eosio,
                    creation_date: 100,
                    abi: b"eosio-abi-v1".to_vec(),
                },
                AccountRow {
                    name: alice,
                    creation_date: 200,
                    abi: Vec::new(),
                },
                AccountRow {
                    name: bob,
                    creation_date: 300,
                    abi: b"bob-abi".to_vec(),
                },
            ],
            account_metadata: vec![
                AccountMetadataRow {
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
                },
                AccountMetadataRow {
                    name: alice,
                    recv_sequence: 3,
                    auth_sequence: 4,
                    code_sequence: 0,
                    abi_sequence: 0,
                    code_hash: [0u8; 32],
                    last_code_update: 0,
                    flags: 0,
                    vm_type: 0,
                    vm_version: 0,
                },
            ],
            account_ram_correction: vec![
                AccountRamCorrectionRow {
                    name: alice,
                    ram_correction: 1024,
                },
                AccountRamCorrectionRow {
                    name: bob,
                    ram_correction: 2048,
                },
            ],
            global_property: GlobalPropertyRow {
                proposed_schedule_block_num: Some(41_990),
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
            },
            protocol_state: ProtocolStateRow {
                activated_protocol_features: vec![ActivatedProtocolFeature {
                    feature_digest: [0xd1u8; 32],
                    activation_block_num: 1,
                }],
                preactivated_protocol_features: vec![[0xd2u8; 32]],
                whitelisted_intrinsics: vec!["env.eosio_assert".to_owned()],
                num_supported_key_types: 3,
            },
            dynamic_global_property: DynamicGlobalPropertyRow {
                global_action_sequence: 987_654_321,
            },
            block_summary: vec![
                BlockSummaryRow {
                    block_id: [0u8; 32],
                },
                BlockSummaryRow {
                    block_id: summary_slot_10,
                },
                BlockSummaryRow {
                    block_id: [0u8; 32],
                },
                BlockSummaryRow {
                    block_id: summary_slot_42,
                },
            ],
            transactions: vec![
                TransactionRow {
                    expiration: 1_700_000_100,
                    trx_id: [0xe1u8; 32],
                },
                TransactionRow {
                    expiration: 1_700_000_200,
                    trx_id: [0xe2u8; 32],
                },
            ],
            generated_transactions: vec![
                GeneratedTransactionRow {
                    trx_id: [0xf1u8; 32],
                    sender: alice,
                    sender_id: 1001,
                    payer: alice,
                    delay_until: 500_000,
                    expiration: 900_000,
                    published: 400_000,
                    packed_trx: b"deferred-payload-a".to_vec(),
                },
                GeneratedTransactionRow {
                    trx_id: [0xf2u8; 32],
                    sender: bob,
                    sender_id: 2002,
                    payer: bob,
                    delay_until: 600_000,
                    expiration: 950_000,
                    published: 450_000,
                    packed_trx: b"deferred-payload-b".to_vec(),
                },
            ],
            // 3 tables => flattened t_id 0, 1, 2
            table_ids: vec![
                TableIdRow {
                    code: eosio_token,
                    scope: alice,
                    table: accounts_tbl,
                    payer: alice,
                    count: 2,
                },
                TableIdRow {
                    code: eosio_token,
                    scope: bob,
                    table: stat_tbl,
                    payer: bob,
                    count: 1,
                },
                TableIdRow {
                    code: eosio,
                    scope: eosio,
                    table: orders_tbl,
                    payer: eosio,
                    count: 2,
                },
            ],
            codes: vec![
                CodeRow {
                    code_hash: [0xc1u8; 32],
                    code: b"\0asm\x01\x00\x00\x00\x01\x04\x01\x60\x00\x00".to_vec(),
                    code_ref_count: 2,
                    first_block_used: 55,
                    vm_type: 0,
                    vm_version: 0,
                },
                CodeRow {
                    code_hash: [0xc2u8; 32],
                    code: b"\0asm\x01\x00\x00\x00".to_vec(),
                    code_ref_count: 1,
                    first_block_used: 88,
                    vm_type: 0,
                    vm_version: 1,
                },
            ],
            key_values: vec![
                KeyValueRow {
                    table_id: 0,
                    primary_key: 100,
                    payer: alice,
                    value: vec![1, 2, 3, 4],
                },
                KeyValueRow {
                    table_id: 0,
                    primary_key: 200,
                    payer: alice,
                    value: vec![5, 6, 7, 8],
                },
                KeyValueRow {
                    table_id: 1,
                    primary_key: 7,
                    payer: bob,
                    value: vec![9, 10],
                },
                KeyValueRow {
                    table_id: 2,
                    primary_key: 99,
                    payer: eosio,
                    value: vec![11, 12, 13],
                },
            ],
            index64: vec![
                Index64Row {
                    table_id: 0,
                    primary_key: 100,
                    payer: alice,
                    secondary_key: 42_000,
                },
                Index64Row {
                    table_id: 2,
                    primary_key: 99,
                    payer: eosio,
                    secondary_key: 99_999,
                },
            ],
            index128: vec![
                Index128Row {
                    table_id: 0,
                    primary_key: 100,
                    payer: alice,
                    secondary_key: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
                },
                Index128Row {
                    table_id: 1,
                    primary_key: 7,
                    payer: bob,
                    secondary_key: 777,
                },
            ],
            index256: vec![
                Index256Row {
                    table_id: 0,
                    primary_key: 100,
                    payer: alice,
                    secondary_key: [0x1111_2222_3333_4444, 0x5555_6666_7777_8888],
                },
                Index256Row {
                    table_id: 2,
                    primary_key: 99,
                    payer: eosio,
                    secondary_key: [1, 2],
                },
            ],
            index_double: vec![
                IndexDoubleRow {
                    table_id: 0,
                    primary_key: 100,
                    payer: alice,
                    secondary_key_bits: 0x0000_0000_0000_0000, // +0.0
                },
                IndexDoubleRow {
                    table_id: 0,
                    primary_key: 200,
                    payer: alice,
                    secondary_key_bits: 0x8000_0000_0000_0000, // -0.0
                },
            ],
            index_long_double: vec![
                IndexLongDoubleRow {
                    table_id: 2,
                    primary_key: 99,
                    payer: eosio,
                    secondary_key_bits: [0u8; 16], // +0.0 quad
                },
                IndexLongDoubleRow {
                    table_id: 2,
                    primary_key: 100,
                    payer: eosio,
                    secondary_key_bits: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80], // -0.0 quad
                },
            ],
            permissions: vec![
                // Reserved sentinel row 0 (matches authorization_manager.cpp:66-75)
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
                    auth: sample_auth.clone(),
                },
                PermissionRow {
                    parent: 0,
                    owner: alice,
                    name: owner,
                    last_updated: 900_000,
                    last_used: 1_500_000,
                    auth: sample_auth,
                },
            ],
            permission_links: vec![
                PermissionLinkRow {
                    account: alice,
                    code: eosio_token,
                    message_type: transfer,
                    required_permission: active,
                },
                PermissionLinkRow {
                    account: bob,
                    code: eosio_token,
                    message_type: transfer,
                    required_permission: owner,
                },
            ],
            resource_limits: vec![
                ResourceLimitsRow {
                    owner: alice,
                    net_weight: 10_000,
                    cpu_weight: 20_000,
                    ram_bytes: 65_536,
                },
                ResourceLimitsRow {
                    owner: bob,
                    net_weight: 5_000,
                    cpu_weight: 8_000,
                    ram_bytes: 16_384,
                },
            ],
            resource_usage: vec![
                ResourceUsageRow {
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
                },
                ResourceUsageRow {
                    owner: bob,
                    net_usage: UsageAccumulator::default(),
                    cpu_usage: UsageAccumulator::default(),
                    ram_usage: 1_024,
                },
            ],
            resource_limits_state: ResourceLimitsStateRow {
                average_block_net_usage: UsageAccumulator {
                    last_ordinal: 42_000,
                    value_ex: 10_000,
                    consumed: 5_000,
                },
                average_block_cpu_usage: UsageAccumulator {
                    last_ordinal: 42_000,
                    value_ex: 20_000,
                    consumed: 10_000,
                },
                pending_net_usage: 0,
                pending_cpu_usage: 0,
                total_net_weight: 15_000,
                total_cpu_weight: 28_000,
                total_ram_bytes: 81_920,
                virtual_net_limit: 1_048_576,
                virtual_cpu_limit: 200_000,
            },
            resource_limits_config: ResourceLimitsConfigRow {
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
                net_limit_parameters: ElasticLimitParameters {
                    target: 104_857,
                    max: 1_048_576,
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
                account_cpu_usage_average_window: 172_800,
                account_net_usage_average_window: 172_800,
            },
        }
    }

    fn build_bytes(&self) -> Vec<u8> {
        self.build_bytes_with_extras(&[], None, None)
    }

    fn build_bytes_with_extras(
        &self,
        gp_trailing: &[u8],
        unknown_section: Option<(&str, u64, &[u8])>,
        omit_section: Option<SnapshotSection>,
    ) -> Vec<u8> {
        let mut builder = SnapshotBuilder::v8();
        let sections: [(SnapshotSection, SectionData); 24] = [
            (
                SnapshotSection::BlockState,
                SectionData::BlockState(Box::new(self.block_state.clone())),
            ),
            (
                SnapshotSection::Account,
                SectionData::Account(self.accounts.clone()),
            ),
            (
                SnapshotSection::AccountMetadata,
                SectionData::AccountMetadata(self.account_metadata.clone()),
            ),
            (
                SnapshotSection::AccountRamCorrection,
                SectionData::AccountRamCorrection(self.account_ram_correction.clone()),
            ),
            (
                SnapshotSection::GlobalProperty,
                SectionData::GlobalProperty(self.global_property.clone()),
            ),
            (
                SnapshotSection::ProtocolState,
                SectionData::ProtocolState(self.protocol_state.clone()),
            ),
            (
                SnapshotSection::DynamicGlobalProperty,
                SectionData::DynamicGlobalProperty(self.dynamic_global_property),
            ),
            (
                SnapshotSection::BlockSummary,
                SectionData::BlockSummary(self.block_summary.clone()),
            ),
            (
                SnapshotSection::Transaction,
                SectionData::Transaction(self.transactions.clone()),
            ),
            (
                SnapshotSection::GeneratedTransaction,
                SectionData::GeneratedTransaction(self.generated_transactions.clone()),
            ),
            (
                SnapshotSection::TableId,
                SectionData::TableId(self.table_ids.clone()),
            ),
            (SnapshotSection::Code, SectionData::Code(self.codes.clone())),
            (
                SnapshotSection::KeyValue,
                SectionData::KeyValue(self.key_values.clone()),
            ),
            (
                SnapshotSection::Index64,
                SectionData::Index64(self.index64.clone()),
            ),
            (
                SnapshotSection::Index128,
                SectionData::Index128(self.index128.clone()),
            ),
            (
                SnapshotSection::Index256,
                SectionData::Index256(self.index256.clone()),
            ),
            (
                SnapshotSection::IndexDouble,
                SectionData::IndexDouble(self.index_double.clone()),
            ),
            (
                SnapshotSection::IndexLongDouble,
                SectionData::IndexLongDouble(self.index_long_double.clone()),
            ),
            (
                SnapshotSection::Permission,
                SectionData::Permission(self.permissions.clone()),
            ),
            (
                SnapshotSection::PermissionLink,
                SectionData::PermissionLink(self.permission_links.clone()),
            ),
            (
                SnapshotSection::ResourceLimits,
                SectionData::ResourceLimits(self.resource_limits.clone()),
            ),
            (
                SnapshotSection::ResourceUsage,
                SectionData::ResourceUsage(self.resource_usage.clone()),
            ),
            (
                SnapshotSection::ResourceLimitsState,
                SectionData::ResourceLimitsState(self.resource_limits_state),
            ),
            (
                SnapshotSection::ResourceLimitsConfig,
                SectionData::ResourceLimitsConfig(self.resource_limits_config),
            ),
        ];

        for (sec, data) in &sections {
            if omit_section == Some(*sec) {
                continue;
            }
            if *sec == SnapshotSection::GlobalProperty && !gp_trailing.is_empty() {
                let mut w = BinWriter::new();
                self.global_property.encode(&mut w);
                w.write_raw(gp_trailing);
                builder.push_raw_section(sec.section_name(), 1, w.as_slice());
            } else {
                builder.push_section(data);
            }
            if *sec == SnapshotSection::Code
                && let Some((name, rows, payload)) = unknown_section
            {
                builder.push_raw_section(name, rows, payload);
            }
        }

        builder.finish()
    }
}

#[test]
fn rejects_v7_and_legacy_and_future_snapshots() {
    let valid_v8 = FullV8Fixture::sample().build_bytes();

    for bad_ver in [0u32, 1, 2, 3, 4, 5, 6, 7, 9, 12] {
        let bad_snap = SnapshotBuilder::with_version(bad_ver).finish();
        let err = compare_snapshots(
            SnapshotSource::Bytes(&valid_v8),
            SnapshotSource::Bytes(&bad_snap),
            CompareOptions::default(),
        )
        .expect_err("non-v8 snapshot must be rejected");
        assert!(
            matches!(err, SnapshotError::UnsupportedVersion { found, .. } if found == bad_ver),
            "expected UnsupportedVersion({bad_ver}), got {err:?}"
        );
        if bad_ver == 7 {
            assert!(
                err.to_string().contains("v7"),
                "v7 rejection must cite Spring 1.0.0 v7 bug: {err}"
            );
        }
    }
}

#[test]
fn zero_false_positives_under_full_scrambling_raw_and_zstd() {
    let lhs_fx = FullV8Fixture::sample();
    let mut rhs_fx = lhs_fx.clone();

    // 1. Scramble by_id row order across EVERY non-positional multi-row section.
    //    (Note: `block_summary_object` is a positional TaPoS ring indexed by row position
    //     `block_num & 0xffff` per Spring `controller.cpp:4724,6006`, so reversing it is a
    //     real consensus divergence and MUST NOT be scrambled.)
    rhs_fx.accounts.reverse();
    rhs_fx.account_metadata.reverse();
    rhs_fx.account_ram_correction.reverse();
    rhs_fx.transactions.reverse();
    rhs_fx.generated_transactions.reverse();
    rhs_fx.codes.reverse();
    rhs_fx.permissions.reverse();
    rhs_fx.permission_links.reverse();
    rhs_fx.resource_limits.reverse();
    rhs_fx.resource_usage.reverse();

    // 2. Permute table_id_object completely: [0, 1, 2] -> [2, 0, 1] (remap: 0->1, 1->2, 2->0)
    //    AND scramble contract row order AND split table_id=1 across non-contiguous chunks!
    rhs_fx.table_ids = vec![
        lhs_fx.table_ids[2],
        lhs_fx.table_ids[0],
        lhs_fx.table_ids[1],
    ];
    let remap = |tid: i64| match tid {
        0 => 1,
        1 => 2,
        2 => 0,
        other => other,
    };
    // Interleave table chunks so declared chunk-header row count ALSO differs while logical rows match!
    rhs_fx.key_values = vec![
        KeyValueRow {
            table_id: remap(lhs_fx.key_values[0].table_id),
            ..lhs_fx.key_values[0].clone()
        },
        KeyValueRow {
            table_id: remap(lhs_fx.key_values[3].table_id),
            ..lhs_fx.key_values[3].clone()
        },
        KeyValueRow {
            table_id: remap(lhs_fx.key_values[1].table_id),
            ..lhs_fx.key_values[1].clone()
        },
        KeyValueRow {
            table_id: remap(lhs_fx.key_values[2].table_id),
            ..lhs_fx.key_values[2].clone()
        },
    ];
    for r in &mut rhs_fx.index64 {
        r.table_id = remap(r.table_id);
    }
    rhs_fx.index64.reverse();
    for r in &mut rhs_fx.index128 {
        r.table_id = remap(r.table_id);
    }
    rhs_fx.index128.reverse();
    for r in &mut rhs_fx.index256 {
        r.table_id = remap(r.table_id);
    }
    rhs_fx.index256.reverse();
    for r in &mut rhs_fx.index_double {
        r.table_id = remap(r.table_id);
    }
    rhs_fx.index_double.reverse();
    for r in &mut rhs_fx.index_long_double {
        r.table_id = remap(r.table_id);
    }
    rhs_fx.index_long_double.reverse();

    // 3. Mutate non-consensus `code_object::first_block_used` on every code row.
    for c in &mut rhs_fx.codes {
        c.first_block_used = c.first_block_used.wrapping_add(50_000);
    }

    let lhs_raw = lhs_fx.build_bytes();
    let rhs_raw = rhs_fx.build_bytes();
    assert_ne!(lhs_raw, rhs_raw, "raw snapshot bytes must genuinely differ");

    // Raw comparison with default normalization => ZERO diffs, all 25 sections matched!
    let opts = CompareOptions {
        require_all_25_sections: true,
        compute_raw_sha256: true,
        ..CompareOptions::default()
    };
    let report = compare_snapshots(&lhs_raw, &rhs_raw, opts).expect("compare raw");
    assert!(
        report.is_equivalent(),
        "expected 0 diffs after canonical normalization, got: {:?}",
        report.diffs
    );
    assert_eq!(report.sections_matched, 25);
    assert_eq!(report.block_num, 42_000);
    assert_eq!(
        report.lhs_summary.canonical_root_hash,
        report.rhs_summary.canonical_root_hash
    );
    // Raw integrity hashes MUST differ while canonical root hashes match identically!
    assert_ne!(
        report.reference_integrity_hash,
        report.candidate_integrity_hash
    );

    // Same proof over zstd-compressed `.bin.zst` streams!
    let lhs_zst = ruzstd::encoding::compress_to_vec(
        lhs_raw.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let rhs_zst = ruzstd::encoding::compress_to_vec(
        rhs_raw.as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let comparator = V8SnapshotComparator::new();
    let zst_report = comparator
        .compare(
            &OwnedSnapshotSource::Bytes(lhs_zst),
            &OwnedSnapshotSource::Bytes(rhs_zst),
            LogicalNormalizationOptions::default(),
        )
        .expect("compare zstd");
    assert!(zst_report.is_equivalent());
    assert_eq!(zst_report.sections_matched, 25);

    // Enabling `--strict-code-meta` MUST catch the `first_block_used` difference!
    let strict_report = compare_snapshots(
        &lhs_raw,
        &rhs_raw,
        CompareOptions {
            strict_code_meta: true,
            ..CompareOptions::default()
        },
    )
    .expect("strict code meta compare");
    assert!(!strict_report.is_equivalent());
    assert_eq!(strict_report.diffs.len(), 1);
    assert_eq!(strict_report.diffs[0].section, SnapshotSection::Code);
    assert!(
        strict_report.diffs[0]
            .first_mismatch
            .contains("first_block_used"),
        "expected first_block_used diagnostic, got: {}",
        strict_report.diffs[0].first_mismatch
    );

    // Disabling row-order normalization MUST flag the permuted sections!
    let unnorm_report = compare_snapshots(
        &lhs_raw,
        &rhs_raw,
        CompareOptions {
            normalize_by_id_order: false,
            ..CompareOptions::default()
        },
    )
    .expect("unnormalized compare");
    assert!(!unnorm_report.is_equivalent());
    assert!(unnorm_report.diffs.len() >= 10);
}

#[test]
fn detects_single_bit_flip_across_all_24_post_header_sections() {
    let base = FullV8Fixture::sample();
    let base_bytes = base.build_bytes();

    type MutationCase = (
        &'static str,
        SnapshotSection,
        &'static str,
        Box<dyn Fn(&mut FullV8Fixture)>,
    );

    let cases: Vec<MutationCase> = vec![
        // 1. BlockState (Savanna finality)
        (
            "block_state.finalizer_policy_generation",
            SnapshotSection::BlockState,
            "singleton",
            Box::new(|f| {
                f.block_state
                    .savanna
                    .as_mut()
                    .unwrap()
                    .finalizer_policy_generation ^= 1;
            }),
        ),
        (
            "block_state.latest_qc_claim_block_active_finalizer_policy",
            SnapshotSection::BlockState,
            "singleton",
            Box::new(|f| {
                f.block_state
                    .savanna
                    .as_mut()
                    .unwrap()
                    .latest_qc_claim_block_active_finalizer_policy
                    .as_mut()
                    .unwrap()
                    .finalizers[0]
                    .public_key[95] ^= 1;
            }),
        ),
        // 2. Account
        (
            "account.abi",
            SnapshotSection::Account,
            "account=eosio",
            Box::new(|f| f.accounts[0].abi[0] ^= 1),
        ),
        // 3. AccountMetadata
        (
            "account_metadata.flags",
            SnapshotSection::AccountMetadata,
            "account=eosio",
            Box::new(|f| f.account_metadata[0].flags ^= 1),
        ),
        // 4. AccountRamCorrection (SHiP-omitted #1)
        (
            "account_ram_correction.ram_correction",
            SnapshotSection::AccountRamCorrection,
            "account=alice",
            Box::new(|f| f.account_ram_correction[0].ram_correction ^= 1),
        ),
        // 5. GlobalProperty
        (
            "global_property.wasm_config.max_call_depth",
            SnapshotSection::GlobalProperty,
            "singleton",
            Box::new(|f| f.global_property.wasm_configuration.max_call_depth ^= 1),
        ),
        // 6. ProtocolState
        (
            "protocol_state.num_supported_key_types",
            SnapshotSection::ProtocolState,
            "singleton",
            Box::new(|f| f.protocol_state.num_supported_key_types ^= 1),
        ),
        // 7. DynamicGlobalProperty (SHiP-omitted #2)
        (
            "dynamic_global_property.global_action_sequence",
            SnapshotSection::DynamicGlobalProperty,
            "singleton",
            Box::new(|f| f.dynamic_global_property.global_action_sequence ^= 1),
        ),
        // 8. BlockSummary (SHiP-omitted #3 — positional TaPoS slot 3 + slot 0 flip)
        (
            "block_summary.block_id_hash_bit",
            SnapshotSection::BlockSummary,
            "slot=3",
            Box::new(|f| f.block_summary[3].block_id[31] ^= 1),
        ),
        (
            "block_summary.zero_slot_bit",
            SnapshotSection::BlockSummary,
            "slot=0",
            Box::new(|f| f.block_summary[0].block_id[31] ^= 1),
        ),
        // 9. Transaction (SHiP-omitted #4)
        (
            "transaction.expiration",
            SnapshotSection::Transaction,
            "trx_id=e1e1e1e1",
            Box::new(|f| f.transactions[0].expiration ^= 1),
        ),
        // 10. GeneratedTransaction
        (
            "generated_transaction.packed_trx",
            SnapshotSection::GeneratedTransaction,
            "trx_id=f1f1f1f1",
            Box::new(|f| f.generated_transactions[0].packed_trx[0] ^= 1),
        ),
        // 11. TableId (both count and payer — count is SHiP-omitted!)
        (
            "table_id.count",
            SnapshotSection::TableId,
            "table(code=eosio.token, scope=alice, table=accounts)",
            Box::new(|f| f.table_ids[0].count ^= 1),
        ),
        (
            "table_id.payer",
            SnapshotSection::TableId,
            "table(code=eosio.token, scope=bob, table=stat)",
            Box::new(|f| f.table_ids[1].payer ^= 1),
        ),
        // 12. Code (both bytecode and code_ref_count)
        (
            "code.wasm_bytecode",
            SnapshotSection::Code,
            "code(hash=c1c1c1c1",
            Box::new(|f| f.codes[0].code[8] ^= 1),
        ),
        (
            "code.code_ref_count",
            SnapshotSection::Code,
            "code(hash=c2c2c2c2",
            Box::new(|f| f.codes[1].code_ref_count ^= 1),
        ),
        // 13. KeyValue (both value and payer)
        (
            "key_value.value",
            SnapshotSection::KeyValue,
            "table(code=eosio.token, scope=alice, table=accounts) pk=100",
            Box::new(|f| f.key_values[0].value[2] ^= 1),
        ),
        (
            "key_value.payer",
            SnapshotSection::KeyValue,
            "table(code=eosio.token, scope=bob, table=stat) pk=7",
            Box::new(|f| f.key_values[2].payer ^= 1),
        ),
        // 14. Index64
        (
            "index64.secondary_key",
            SnapshotSection::Index64,
            "table(code=eosio.token, scope=alice, table=accounts) pk=100",
            Box::new(|f| f.index64[0].secondary_key ^= 1),
        ),
        // 15. Index128
        (
            "index128.secondary_key",
            SnapshotSection::Index128,
            "table(code=eosio.token, scope=bob, table=stat) pk=7",
            Box::new(|f| f.index128[1].secondary_key ^= 1),
        ),
        // 16. Index256
        (
            "index256.secondary_key",
            SnapshotSection::Index256,
            "table(code=eosio, scope=eosio, table=orders) pk=99",
            Box::new(|f| f.index256[1].secondary_key[1] ^= 1),
        ),
        // 17. IndexDouble (+0.0 -> -0.0 sign-bit flip!)
        (
            "index_double.sign_bit_pos_zero_to_neg_zero",
            SnapshotSection::IndexDouble,
            "table(code=eosio.token, scope=alice, table=accounts) pk=100",
            Box::new(|f| f.index_double[0].secondary_key_bits ^= 1u64 << 63),
        ),
        // 18. IndexLongDouble (+0.0 -> -0.0 quad sign-bit flip!)
        (
            "index_long_double.sign_bit_pos_zero_to_neg_zero",
            SnapshotSection::IndexLongDouble,
            "table(code=eosio, scope=eosio, table=orders) pk=99",
            Box::new(|f| f.index_long_double[0].secondary_key_bits[15] ^= 0x80),
        ),
        // 19. Permission (inlined permission_usage_object::last_used [SHiP-omitted #5] + auth)
        (
            "permission.last_used_permission_usage_object",
            SnapshotSection::Permission,
            "alice@active",
            Box::new(|f| f.permissions[1].last_used ^= 1),
        ),
        (
            "permission.auth.threshold",
            SnapshotSection::Permission,
            "alice@owner",
            Box::new(|f| f.permissions[2].auth.threshold ^= 1),
        ),
        // 20. PermissionLink
        (
            "permission_link.required_permission",
            SnapshotSection::PermissionLink,
            "link(account=alice, code=eosio.token, action=transfer)",
            Box::new(|f| f.permission_links[0].required_permission ^= 1),
        ),
        // 21. ResourceLimits
        (
            "resource_limits.ram_bytes",
            SnapshotSection::ResourceLimits,
            "account=alice",
            Box::new(|f| f.resource_limits[0].ram_bytes ^= 1),
        ),
        // 22. ResourceUsage
        (
            "resource_usage.ram_usage",
            SnapshotSection::ResourceUsage,
            "account=bob",
            Box::new(|f| f.resource_usage[1].ram_usage ^= 1),
        ),
        // 23. ResourceLimitsState
        (
            "resource_limits_state.virtual_cpu_limit",
            SnapshotSection::ResourceLimitsState,
            "singleton",
            Box::new(|f| f.resource_limits_state.virtual_cpu_limit ^= 1),
        ),
        // 24. ResourceLimitsConfig
        (
            "resource_limits_config.account_cpu_usage_average_window",
            SnapshotSection::ResourceLimitsConfig,
            "singleton",
            Box::new(|f| f.resource_limits_config.account_cpu_usage_average_window ^= 1),
        ),
    ];

    // Confirm EVERY SINGLE ONE of the 24 post-header sections is covered!
    let mut covered = std::collections::BTreeSet::new();
    for (label, expected_section, expected_key_substr, mutate) in &cases {
        covered.insert(*expected_section);

        let mut mutated = base.clone();
        mutate(&mut mutated);
        let mutated_bytes = mutated.build_bytes();

        let report = compare_snapshots(
            &base_bytes,
            &mutated_bytes,
            CompareOptions {
                require_all_25_sections: true,
                ..CompareOptions::default()
            },
        )
        .unwrap_or_else(|e| panic!("case {label} failed unexpectedly: {e}"));

        assert!(
            !report.is_equivalent(),
            "case {label} ({expected_section:?}): 1-bit flip went undetected!"
        );
        assert_eq!(
            report.diffs.len(),
            1,
            "case {label}: expected exactly 1 mismatched section, got {:?}",
            report.diffs
        );
        assert_eq!(
            report.diffs[0].section, *expected_section,
            "case {label}: wrong section reported"
        );
        assert_eq!(
            report.sections_matched, 24,
            "case {label}: all other 24/25 sections should match"
        );
        assert!(
            !report.diffs[0].row_diffs.is_empty(),
            "case {label}: row_diffs must contain exact logical key diagnostic"
        );
        assert!(
            report.diffs[0].row_diffs[0]
                .logical_key
                .contains(expected_key_substr),
            "case {label}: expected logical_key containing '{expected_key_substr}', got '{}'",
            report.diffs[0].row_diffs[0].logical_key
        );
        assert_ne!(
            report.lhs_summary.canonical_root_hash, report.rhs_summary.canonical_root_hash,
            "case {label}: canonical root hash must change on 1-bit flip"
        );
    }

    // Verify 24 / 24 post-header sections were tested (every section in SnapshotSection::ALL[1..]).
    assert_eq!(covered.len(), 24);
    for &sec in &SnapshotSection::ALL[1..] {
        assert!(
            covered.contains(&sec),
            "missing perturbation test for {sec:?}"
        );
    }
}

#[test]
fn handles_fork_unknown_sections_and_trailing_extension_bytes_gracefully() {
    let fx = FullV8Fixture::sample();
    let fork_section_name = "eosio::chain::account_free_actions_object";
    let fork_payload = b"ultra-free-actions-v1-payload";
    let fork_payload_flipped = b"ultra-free-actions-v1-payloae";

    // Identical snapshots with Ultra-style 1-byte trailing GP extension + unknown section => 0 diffs!
    let lhs = fx.build_bytes_with_extras(&[0x01], Some((fork_section_name, 7, fork_payload)), None);
    let rhs = fx.build_bytes_with_extras(&[0x01], Some((fork_section_name, 7, fork_payload)), None);

    let eq_report = compare_snapshots(&lhs, &rhs, CompareOptions::default()).expect("fork eq");
    assert!(eq_report.is_equivalent());
    assert_eq!(eq_report.sections_matched, 25);
    assert_eq!(eq_report.lhs_summary.unknown_sections.len(), 1);
    assert_eq!(
        eq_report.lhs_summary.unknown_sections[0].name,
        fork_section_name
    );
    assert_eq!(eq_report.lhs_summary.trailing_byte_sections.len(), 1);
    assert_eq!(
        eq_report.lhs_summary.trailing_byte_sections[0].section,
        SnapshotSection::GlobalProperty
    );
    assert_eq!(
        eq_report.lhs_summary.trailing_byte_sections[0].trailing_bytes,
        1
    );

    // 1-bit flip in trailing fork byte of global_property_object => caught!
    let rhs_trail_flip =
        fx.build_bytes_with_extras(&[0x00], Some((fork_section_name, 7, fork_payload)), None);
    let trail_report =
        compare_snapshots(&lhs, &rhs_trail_flip, CompareOptions::default()).expect("trail diff");
    assert!(!trail_report.is_equivalent());
    assert_eq!(trail_report.diffs.len(), 1);
    assert_eq!(
        trail_report.diffs[0].section,
        SnapshotSection::GlobalProperty
    );
    assert!(trail_report.diffs[0].trailing_bytes_mismatch);
    assert_eq!(
        trail_report.diffs[0].row_diffs[0].kind,
        RowDiffKind::TrailingBytesMismatch
    );

    // 1-bit flip in unknown fork section => caught in unknown_section_diffs!
    let rhs_unk_flip = fx.build_bytes_with_extras(
        &[0x01],
        Some((fork_section_name, 7, fork_payload_flipped)),
        None,
    );
    let unk_report =
        compare_snapshots(&lhs, &rhs_unk_flip, CompareOptions::default()).expect("unk diff");
    assert!(!unk_report.is_equivalent());
    assert!(unk_report.diffs.is_empty());
    assert_eq!(unk_report.unknown_section_diffs.len(), 1);
    assert_eq!(unk_report.unknown_section_diffs[0].name, fork_section_name);

    // Strict flags cleanly reject trailing bytes / unknown sections when disabled.
    assert!(matches!(
        compare_snapshots(
            &lhs,
            &rhs,
            CompareOptions {
                allow_trailing_bytes: false,
                ..CompareOptions::default()
            }
        ),
        Err(SnapshotError::MalformedSection { .. })
    ));
    assert!(matches!(
        compare_snapshots(
            &lhs,
            &rhs,
            CompareOptions {
                allow_unknown_sections: false,
                ..CompareOptions::default()
            }
        ),
        Err(SnapshotError::MalformedSection { .. })
    ));
}

#[test]
fn detects_missing_section_row_deletion_insertion_and_duplicate_keys() {
    let base = FullV8Fixture::sample();
    let base_bytes = base.build_bytes();

    // 1. Missing section on RHS
    let missing_sec_bytes =
        base.build_bytes_with_extras(&[], None, Some(SnapshotSection::AccountRamCorrection));
    let miss_report = compare_snapshots(&base_bytes, &missing_sec_bytes, CompareOptions::default())
        .expect("missing section reported as diff");
    assert!(!miss_report.is_equivalent());
    assert_eq!(miss_report.diffs.len(), 1);
    assert_eq!(
        miss_report.diffs[0].section,
        SnapshotSection::AccountRamCorrection
    );
    assert_eq!(
        miss_report.diffs[0].row_diffs[0].kind,
        RowDiffKind::MissingSection
    );
    assert!(matches!(
        compare_snapshots(
            &base_bytes,
            &missing_sec_bytes,
            CompareOptions {
                require_all_25_sections: true,
                ..CompareOptions::default()
            }
        ),
        Err(SnapshotError::MissingSection(
            "eosio::chain::account_ram_correction_object"
        ))
    ));

    // 2. Deleted row on RHS -> OnlyInLhs
    let mut del_fx = base.clone();
    del_fx.accounts.pop(); // drops bob
    let del_report = compare_snapshots(
        &base_bytes,
        &del_fx.build_bytes(),
        CompareOptions::default(),
    )
    .expect("deleted row");
    assert!(!del_report.is_equivalent());
    assert_eq!(del_report.diffs[0].section, SnapshotSection::Account);
    assert_eq!(
        del_report.diffs[0].row_diffs[0].kind,
        RowDiffKind::OnlyInLhs
    );
    assert_eq!(del_report.diffs[0].row_diffs[0].logical_key, "account=bob");

    // 3. Duplicate identical row on RHS -> LtHash256 does NOT cancel (A + A != 0)!
    let mut dup_fx = base.clone();
    dup_fx.transactions.push(dup_fx.transactions[0]);
    let dup_report = compare_snapshots(
        &base_bytes,
        &dup_fx.build_bytes(),
        CompareOptions::default(),
    )
    .expect("duplicate row");
    assert!(!dup_report.is_equivalent());
    assert_eq!(dup_report.diffs[0].section, SnapshotSection::Transaction);
    assert_eq!(
        dup_report.diffs[0].row_diffs[0].kind,
        RowDiffKind::DuplicateKeyCountMismatch
    );
}

#[test]
fn cli_antelope_snapshot_diff_exit_codes_json_and_strict_code_meta() {
    use std::process::Command;

    let lhs_fx = FullV8Fixture::sample();
    let mut rhs_fx = lhs_fx.clone();
    rhs_fx.accounts.reverse();
    rhs_fx.codes[0].first_block_used += 1000;

    let lhs_zst = ruzstd::encoding::compress_to_vec(
        lhs_fx.build_bytes().as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let rhs_zst = ruzstd::encoding::compress_to_vec(
        rhs_fx.build_bytes().as_slice(),
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    let v7_raw = SnapshotBuilder::with_version(7).finish();

    let dir = std::env::temp_dir().join(format!(
        "antelope-snapshot-diff-cli-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let lhs_path = dir.join("lhs.bin.zst");
    let rhs_path = dir.join("rhs.bin.zst");
    let v7_path = dir.join("legacy-v7.bin");
    std::fs::write(&lhs_path, &lhs_zst).unwrap();
    std::fs::write(&rhs_path, &rhs_zst).unwrap();
    std::fs::write(&v7_path, &v7_raw).unwrap();

    let bin = env!("CARGO_BIN_EXE_antelope-snapshot-diff");

    // 1. Default normalized compare on scrambled .bin.zst pair => exit 0 + valid JSON report!
    let out_eq = Command::new(bin)
        .args([
            "--lhs",
            lhs_path.to_str().unwrap(),
            "--rhs",
            rhs_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run antelope-snapshot-diff");
    assert_eq!(
        out_eq.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out_eq.stderr)
    );
    let parsed: antelope_snapshot::SnapshotDiffReport =
        serde_json::from_slice(&out_eq.stdout).expect("valid JSON SnapshotDiffReport");
    assert!(parsed.is_equivalent());
    assert_eq!(parsed.sections_matched, 25);

    // 2. --strict-code-meta catches first_block_used => exit 1!
    let out_strict = Command::new(bin)
        .args([
            "--lhs",
            lhs_path.to_str().unwrap(),
            "--rhs",
            rhs_path.to_str().unwrap(),
            "--strict-code-meta",
        ])
        .output()
        .expect("run --strict-code-meta");
    assert_eq!(out_strict.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out_strict.stdout);
    assert!(stdout.contains("first_block_used"), "stdout: {stdout}");

    // 3. Spring 1.0.0 v7 snapshot => exit 2!
    let out_v7 = Command::new(bin)
        .args([
            "--lhs",
            lhs_path.to_str().unwrap(),
            "--rhs",
            v7_path.to_str().unwrap(),
        ])
        .output()
        .expect("run v7 rejection");
    assert_eq!(out_v7.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out_v7.stderr).contains("v7"),
        "stderr: {}",
        String::from_utf8_lossy(&out_v7.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

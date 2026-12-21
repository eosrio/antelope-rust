//! End-to-end HTTP API & ABI codec tests verifying Spring v1.2.2 parity (Wave C):
//! - Issue #6: `block_timestamp_type` honors the active chain's `TimingSpec` (Alcor 2025/200ms
//!   vs Vaulta/EOS 2000/500ms) across `get_table_rows`, `abi_bin_to_json`, `abi_json_to_bin`,
//!   and `get_account` system rows.
//! - Issue #7: Spring v1.2.2 value format parity (lowercase hex, `fc::json` 64-bit integer
//!   threshold and fixed-17 floats/doubles, legacy `EOS...` K1 public key formatting while
//!   continuing to accept both `EOS...` and `PUB_K1_...`).
//! - Issue #8: `POST /v1/chain/get_block` decodes Savanna `header_extensions` and
//!   `block_extensions` into structured Spring JSON objects while falling back to `[tag, hex]`
//!   only for unknown tags and keeping `get_raw_block` raw.
//! - Issue #9: `get_table_by_scope`, `get_producer_schedule`, `get_finalizer_info`, and
//!   `get_activated_protocol_features` backed by real `ChainState` + `SavannaBootstrapState`.

use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use antelope_chain::{
    AccountPermissionInfo, AccountQueryInfo, AccountResourceLimit, Authority, ChainInfoSnapshot,
    CurrencyStats, ProducersQueryRequest, ProducersQueryResult, ProtocolFeature, RawCodeAndAbi,
    RawTableRow, TableRowsRawResult, TableRowsRequest, TransactionTrace,
    alcor_mldsa_verify_feature_digest,
};
use antelope_crypto::{bls_public_key_from_secret, bls_sign};
use antelope_finality::{FinalityCore, SavannaBootstrapState};
use antelope_node::account_system_rows::{AccountDetails, AccountDetailsQuery, AccountSystemRows};
use antelope_node::http_api::{
    ActivatedProtocolFeaturesRequest, ActivatedProtocolFeaturesResult, ApiError, BlockLookup,
    ChainApiService, FinalizerInfoResult, FinalizerVoteInfo, HttpApiConfig, HttpApiServer,
    ProducerScheduleInfo, TableByScopeRequest, TableByScopeResult, format_wire_public_key,
    parse_wire_public_key,
};
use antelope_node::read_view::{
    query_activated_protocol_features, query_finalizer_info_from_bootstrap,
    query_producer_schedule_from_bootstrap, query_table_by_scope,
};
use antelope_primitives::{
    AdditionalBlockSignaturesExtension, BlockExtension, BlockHeader, BlockSigningAuthority,
    BlockSigningAuthorityV0, BlockSlot, Checksum256, DynamicBitset, Extension, FinalityExtension,
    FinalizerAuthority, FinalizerPolicy, FinalizerPolicyDiff, HeaderExtension, KeyWeight, Name,
    OrderedDiff, PackedTransaction, ProducerAuthority, ProducerAuthoritySchedule,
    ProducerScheduleChangeExtension, ProposerPolicy, ProposerPolicyDiff, ProtocolFeatureActivation,
    Qc, QcClaim, QcSig, QuorumCertificateExtension, SignedBlock, SignedBlockHeader, TimingSpec,
    Transaction, WireBlsPublicKey, WireBlsSignature, WirePublicKey, WireSignature,
};
use antelope_state::types::{ActivatedProtocolFeature, ProtocolStateRow, TableIdRow};
use antelope_state::{ChainState, MemBackend, ReversibleLimits};
use rs_abieos::{AbiHandle, Abieos, BlockTimestampConfig, CodecOptions};
use serde_json::{Value, json};

const ALCOR_TIMING: TimingSpec = TimingSpec {
    block_interval_ms: 200,
    epoch_ms: 1_735_689_600_000, // 2025-01-01T00:00:00.000 UTC
    blocks_per_round: 12,
};

const VAULTA_TIMING: TimingSpec = TimingSpec {
    block_interval_ms: 500,
    epoch_ms: 946_684_800_000, // 2000-01-01T00:00:00.000 UTC
    blocks_per_round: 12,
};

const PARITY_ABI_JSON: &str = r#"{
    "version": "eosio::abi/1.1",
    "types": [
        { "new_type_name": "slot_ts", "type": "block_timestamp_type" }
    ],
    "structs": [
        {
            "name": "nested_ts",
            "base": "",
            "fields": [
                { "name": "inner_ts", "type": "slot_ts" },
                { "name": "opt_ts", "type": "block_timestamp_type?" },
                { "name": "arr_ts", "type": "block_timestamp_type[]" }
            ]
        },
        {
            "name": "global_row",
            "base": "",
            "fields": [
                { "name": "last_producer_schedule_update", "type": "block_timestamp_type" },
                { "name": "last_name_close", "type": "block_timestamp_type" },
                { "name": "nested", "type": "nested_ts" },
                { "name": "raw_bytes", "type": "bytes" },
                { "name": "hash256", "type": "checksum256" },
                { "name": "upper_label", "type": "string" },
                { "name": "small_i64", "type": "int64" },
                { "name": "big_i64", "type": "int64" },
                { "name": "small_u64", "type": "uint64" },
                { "name": "big_u64", "type": "uint64" },
                { "name": "weight", "type": "float64" },
                { "name": "k1_key", "type": "public_key" },
                { "name": "r1_key", "type": "public_key" }
            ]
        },
        {
            "name": "user_resources",
            "base": "",
            "fields": [
                { "name": "owner", "type": "name" },
                { "name": "net_weight", "type": "asset" },
                { "name": "cpu_weight", "type": "asset" },
                { "name": "ram_bytes", "type": "int64" },
                { "name": "updated_at", "type": "block_timestamp_type" }
            ]
        },
        {
            "name": "setts",
            "base": "",
            "fields": [
                { "name": "when", "type": "block_timestamp_type" },
                { "name": "tag", "type": "bytes" }
            ]
        }
    ],
    "actions": [
        { "name": "setts", "type": "setts", "ricardian_contract": "" }
    ],
    "tables": [
        { "name": "global", "index_type": "i64", "key_names": [], "key_types": [], "type": "global_row" },
        { "name": "userres", "index_type": "i64", "key_names": [], "key_types": [], "type": "user_resources" }
    ],
    "ricardian_clauses": [],
    "error_messages": [],
    "abi_extensions": [],
    "variants": []
}"#;

fn sample_k1_key() -> WirePublicKey {
    WirePublicKey::K1([
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
        0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16,
        0xf8, 0x17, 0x98,
    ])
}

fn sample_r1_key() -> WirePublicKey {
    WirePublicKey::R1([
        0x02, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96,
    ])
}

fn sample_bls_key(seed: u8) -> (WireBlsPublicKey, [u8; 32]) {
    let mut sk = [0u8; 32];
    sk[0] = seed.max(1);
    let pk = bls_public_key_from_secret(&sk).expect("valid BLS key");
    (WireBlsPublicKey(pk.0), sk)
}

fn encode_parity_global_row(abi_bin: &[u8]) -> Vec<u8> {
    // Encode binary row with exact raw slots: 306_065_671 and 0.
    let opts = CodecOptions::default().with_block_timestamp(BlockTimestampConfig::new(
        ALCOR_TIMING.block_interval_ms,
        ALCOR_TIMING.epoch_ms,
    ));
    let mut handle = AbiHandle::from_bin_with_options(abi_bin, opts).expect("load parity ABI");
    let k1_str = format_wire_public_key(&sample_k1_key()).unwrap();
    let r1_str = format_wire_public_key(&sample_r1_key()).unwrap();
    let row_json = json!({
        "last_producer_schedule_update": "2026-12-10T11:38:54.200",
        "last_name_close": "2025-01-01T00:00:00.000",
        "nested": {
            "inner_ts": "2026-12-10T11:38:54.200",
            "opt_ts": "2025-01-01T00:00:00.000",
            "arr_ts": ["2025-01-01T00:00:00.000", "2026-12-10T11:38:54.200"]
        },
        "raw_bytes": "deadbeefcafe",
        "hash256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "upper_label": "KEEP_UPPERCASE_HEX_DEADBEEF",
        "small_i64": 8192,
        "big_i64": "5000000000",
        "small_u64": 4_294_967_295u64,
        "big_u64": "4294967296",
        "weight": 2.5,
        "k1_key": k1_str,
        "r1_key": r1_str
    });
    handle
        .json_to_bin("global_row", &row_json.to_string())
        .expect("encode global_row")
}

fn encode_userres_row(abi_bin: &[u8]) -> Vec<u8> {
    let opts = CodecOptions::default().with_block_timestamp(BlockTimestampConfig::new(
        ALCOR_TIMING.block_interval_ms,
        ALCOR_TIMING.epoch_ms,
    ));
    let mut handle = AbiHandle::from_bin_with_options(abi_bin, opts).expect("load parity ABI");
    handle
        .json_to_bin(
            "user_resources",
            &json!({
                "owner": "alice",
                "net_weight": "1.0000 TLOS",
                "cpu_weight": "2.0000 TLOS",
                "ram_bytes": 16384,
                "updated_at": "2026-12-10T11:38:54.200"
            })
            .to_string(),
        )
        .expect("encode user_resources")
}

struct SpringParityService {
    timing: TimingSpec,
    abi_bin: Vec<u8>,
    global_row_bin: Vec<u8>,
    userres_row_bin: Vec<u8>,
    block_with_all_exts: SignedBlock,
    block_with_known_exts_only: SignedBlock,
    state: Mutex<ChainState<MemBackend>>,
    bootstrap: SavannaBootstrapState,
    votes: Vec<FinalizerVoteInfo>,
}

impl SpringParityService {
    fn new(timing: TimingSpec) -> Self {
        let abieos = Abieos::new();
        let abi_bin = abieos
            .abi_json_to_bin(PARITY_ABI_JSON)
            .expect("compile parity ABI");
        let global_row_bin = encode_parity_global_row(&abi_bin);
        let userres_row_bin = encode_userres_row(&abi_bin);

        let (bls_pk1, bls_sk1) = sample_bls_key(1);
        let (bls_pk2, bls_sk2) = sample_bls_key(2);
        let bls_sig1 = WireBlsSignature(bls_sign(&bls_sk1, b"spring-parity-qc-1").unwrap().0);
        let bls_sig2 = WireBlsSignature(bls_sign(&bls_sk2, b"spring-parity-qc-2").unwrap().0);

        let k1 = sample_k1_key();
        let producer_auth = ProducerAuthority {
            producer_name: Name::from_str("bpa").unwrap(),
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: k1.clone(),
                    weight: 1,
                }],
            }),
        };
        let active_schedule = ProducerAuthoritySchedule {
            version: 3,
            producers: vec![producer_auth.clone()],
        };
        let pending_schedule = ProducerAuthoritySchedule {
            version: 4,
            producers: vec![
                producer_auth.clone(),
                ProducerAuthority {
                    producer_name: Name::from_str("bpb").unwrap(),
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: 1,
                        keys: vec![KeyWeight {
                            key: sample_r1_key(),
                            weight: 1,
                        }],
                    }),
                },
            ],
        };

        let active_fin_policy = FinalizerPolicy {
            generation: 7,
            threshold: 2,
            finalizers: vec![
                FinalizerAuthority {
                    description: "fin-alpha".into(),
                    weight: 1,
                    public_key: bls_pk1,
                },
                FinalizerAuthority {
                    description: "fin-beta".into(),
                    weight: 2,
                    public_key: bls_pk2,
                },
            ],
        };
        let pending_fin_policy = FinalizerPolicy {
            generation: 8,
            threshold: 5_000_000_000u64, // > 0xffffffff -> stringified in JSON
            finalizers: vec![FinalizerAuthority {
                description: "fin-gamma".into(),
                weight: 5_000_000_000u64,
                public_key: bls_pk2,
            }],
        };

        let fin_ext = FinalityExtension {
            qc_claim: QcClaim {
                block_num: 99,
                is_strong_qc: true,
            },
            new_finalizer_policy_diff: Some(FinalizerPolicyDiff {
                generation: 8,
                threshold: 2,
                finalizers_diff: OrderedDiff {
                    remove_indexes: vec![0],
                    insert_indexes: vec![(
                        0,
                        FinalizerAuthority {
                            description: "fin-gamma".into(),
                            weight: 3,
                            public_key: bls_pk2,
                        },
                    )],
                },
            }),
            new_proposer_policy_diff: Some(ProposerPolicyDiff {
                version: 4,
                proposal_time: BlockSlot::new(306_065_671),
                producer_auth_diff: OrderedDiff {
                    remove_indexes: vec![],
                    insert_indexes: vec![(0, producer_auth.clone())],
                },
            }),
        };

        let mut strong_bs = DynamicBitset::new(3);
        strong_bs.set(0, true);
        strong_bs.set(2, true); // MSB-first string => "101"
        let mut weak_bs = DynamicBitset::new(3);
        weak_bs.set(1, true); // MSB-first string => "010"

        let qc_ext = QuorumCertificateExtension {
            qc: Qc {
                block_num: 99,
                active_policy_sig: QcSig {
                    strong_votes: Some(strong_bs.clone()),
                    weak_votes: None,
                    sig: bls_sig1,
                },
                pending_policy_sig: Some(QcSig {
                    strong_votes: Some(strong_bs),
                    weak_votes: Some(weak_bs),
                    sig: bls_sig2,
                }),
            },
        };

        let pfa_digest = ProtocolFeature::Savanna.default_digest();
        let known_header_exts = vec![
            HeaderExtension::ProtocolFeatureActivation(ProtocolFeatureActivation {
                protocol_features: vec![pfa_digest],
            })
            .to_extension()
            .unwrap(),
            HeaderExtension::ProducerScheduleChange(ProducerScheduleChangeExtension(
                active_schedule.clone(),
            ))
            .to_extension()
            .unwrap(),
            HeaderExtension::Finality(fin_ext).to_extension().unwrap(),
        ];
        let known_block_exts = vec![
            BlockExtension::AdditionalBlockSignatures(AdditionalBlockSignaturesExtension {
                signatures: vec![WireSignature::K1([0x1fu8; 65])],
            })
            .to_extension()
            .unwrap(),
            BlockExtension::QuorumCertificate(Box::new(qc_ext))
                .to_extension()
                .unwrap(),
        ];

        let mut prev = [0u8; 32];
        prev[0..4].copy_from_slice(&99u32.to_be_bytes());
        let make_block = |h_exts: Vec<Extension>, b_exts: Vec<Extension>| SignedBlock {
            signed_header: SignedBlockHeader {
                header: BlockHeader {
                    timestamp: BlockSlot::new(306_065_671),
                    producer: Name::from_str("bpa").unwrap(),
                    confirmed: 0,
                    previous: Checksum256::from_bytes(prev),
                    transaction_mroot: Checksum256::ZERO,
                    action_mroot: Checksum256::ZERO,
                    schedule_version: 3,
                    new_producers: None,
                    header_extensions: h_exts,
                },
                producer_signature: WireSignature::K1([0x1fu8; 65]),
            },
            transactions: Vec::new(),
            block_extensions: b_exts,
        };

        let mut all_h_exts = known_header_exts.clone();
        all_h_exts.push(Extension {
            kind: 99,
            data: vec![0xca, 0xfe],
        });
        let mut all_b_exts = known_block_exts.clone();
        all_b_exts.push(Extension {
            kind: 77,
            data: vec![0xba, 0xbe],
        });

        let block_with_all_exts = make_block(all_h_exts, all_b_exts);
        let block_with_known_exts_only = make_block(known_header_exts, known_block_exts);

        // Seed real ChainState<MemBackend> for Issue #9 queries.
        let mut state = ChainState::with_backend(MemBackend::new(), ReversibleLimits::default());
        let eosio_token = Name::from_str("eosio.token").unwrap().as_u64();
        let accounts_tbl = Name::from_str("accounts").unwrap().as_u64();
        let stat_tbl = Name::from_str("stat").unwrap().as_u64();
        for (scope_s, table, payer_s, count) in [
            ("alice", accounts_tbl, "alice", 2),
            ("bob", accounts_tbl, "bob", 1),
            ("bob", stat_tbl, "eosio.token", 3),
            ("carol", accounts_tbl, "carol", 5),
        ] {
            state
                .put_table_id(&TableIdRow {
                    code: eosio_token,
                    scope: Name::from_str(scope_s).unwrap().as_u64(),
                    table,
                    payer: Name::from_str(payer_s).unwrap().as_u64(),
                    count,
                })
                .expect("put table_id");
        }
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: vec![
                    ActivatedProtocolFeature {
                        feature_digest: ProtocolFeature::PreactivateFeature.default_digest().0,
                        activation_block_num: 1,
                    },
                    ActivatedProtocolFeature {
                        feature_digest: ProtocolFeature::Savanna.default_digest().0,
                        activation_block_num: 10,
                    },
                    ActivatedProtocolFeature {
                        feature_digest: alcor_mldsa_verify_feature_digest().0,
                        activation_block_num: 25,
                    },
                ],
                preactivated_protocol_features: Vec::new(),
                whitelisted_intrinsics: Vec::new(),
                num_supported_key_types: 5,
            })
            .expect("put protocol_state");

        let bootstrap = SavannaBootstrapState {
            block_id: block_with_known_exts_only.block_id().unwrap(),
            header: block_with_known_exts_only.signed_header.header.clone(),
            activated_protocol_features: Default::default(),
            core: FinalityCore::create_for_genesis_block(Checksum256::ZERO, BlockSlot::new(0)),
            active_finalizer_policy: active_fin_policy.into(),
            active_proposer_policy: ProposerPolicy {
                proposal_time: BlockSlot::new(0),
                proposer_schedule: active_schedule,
            },
            latest_proposed_proposer_policy: None,
            latest_pending_proposer_policy: Some(ProposerPolicy {
                proposal_time: BlockSlot::new(10),
                proposer_schedule: pending_schedule,
            }),
            proposed_finalizer_policies: Vec::new(),
            pending_finalizer_policy: Some((100, pending_fin_policy.into())),
            latest_qc_claim_block_active_finalizer_policy: None,
            finalizer_policy_generation: 8,
            last_pending_finalizer_policy_digest: Checksum256::ZERO,
            last_pending_finalizer_policy_start_timestamp: BlockSlot::new(0),
        };

        let votes = vec![
            FinalizerVoteInfo {
                description: "fin-beta".into(),
                public_key: bls_pk2,
                is_vote_strong: true,
                finalizer_policy_generation: 7,
                voted_for_block_id: Checksum256::from_bytes(prev),
                voted_for_block_num: 99,
                voted_for_block_timestamp: BlockSlot::new(306_065_671),
            },
            FinalizerVoteInfo {
                description: "fin-alpha".into(),
                public_key: bls_pk1,
                is_vote_strong: false,
                finalizer_policy_generation: 7,
                voted_for_block_id: Checksum256::from_bytes(prev),
                voted_for_block_num: 98,
                voted_for_block_timestamp: BlockSlot::new(0),
            },
        ];

        Self {
            timing,
            abi_bin,
            global_row_bin,
            userres_row_bin,
            block_with_all_exts,
            block_with_known_exts_only,
            state: Mutex::new(state),
            bootstrap,
            votes,
        }
    }
}

impl ChainApiService for SpringParityService {
    fn timing_spec(&self) -> TimingSpec {
        self.timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        let id = self.block_with_known_exts_only.block_id().unwrap();
        Ok(ChainInfoSnapshot {
            chain_id: Checksum256::from_bytes([0xaa; 32]),
            head_block_num: 100,
            head_block_id: id,
            head_block_slot: BlockSlot::new(306_065_671),
            head_block_time_us: self
                .timing
                .slot_to_timestamp_us(BlockSlot::new(306_065_671))
                .unwrap(),
            head_block_producer: Name::from_str("bpa").unwrap(),
            last_irreversible_block_num: 99,
            last_irreversible_block_id: id,
            last_irreversible_block_time_us: Some(
                self.timing
                    .slot_to_timestamp_us(BlockSlot::new(306_065_671))
                    .unwrap(),
            ),
            fork_db_head_block_num: 100,
            fork_db_head_block_id: id,
            virtual_block_cpu_limit: 200_000_000,
            virtual_block_net_limit: 1_048_576_000,
            block_cpu_limit: 200_000,
            block_net_limit: 1_048_576,
            total_cpu_weight: 5_000_000_000, // > 0xffffffff -> string
            total_net_weight: 1_000,         // <= 0xffffffff -> number
            earliest_available_block_num: 1,
        })
    }

    fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        match lookup {
            BlockLookup::Num(100) => Ok(self.block_with_all_exts.clone()),
            BlockLookup::Num(101) => Ok(self.block_with_known_exts_only.clone()),
            other => Err(ApiError::UnknownBlock(format!("{other:?}"))),
        }
    }

    fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
        Ok(AccountQueryInfo {
            account_name: account,
            head_block_num: 100,
            head_block_time_us: self.timing.slot_to_timestamp_us(BlockSlot::new(0)).unwrap(),
            privileged: false,
            last_code_update_us: self.timing.slot_to_timestamp_us(BlockSlot::new(0)).unwrap(),
            created_us: self.timing.slot_to_timestamp_us(BlockSlot::new(0)).unwrap(),
            ram_quota: 5_000_000_000, // > 0xffffffff -> string
            net_weight: 10_000,       // <= 0xffffffff -> number
            cpu_weight: -5_000_000_000,
            net_limit: AccountResourceLimit {
                used: 128,
                available: 5_000_000_000,
                max: 5_000_000_128,
                last_usage_update_slot: 0,
                current_used: 0,
            },
            cpu_limit: AccountResourceLimit {
                used: 50,
                available: 950,
                max: 1_000,
                last_usage_update_slot: 0,
                current_used: 0,
            },
            ram_usage: 4096,
            code_hash: Checksum256::ZERO,
            vm_type: 0,
            vm_version: 0,
            abi_bytes: self.abi_bin.clone(),
            permissions: vec![AccountPermissionInfo {
                perm_name: Name::from_str("active").unwrap(),
                parent: Name::from_str("owner").unwrap(),
                required_auth: Authority {
                    threshold: 1,
                    keys: vec![
                        KeyWeight {
                            key: sample_k1_key(),
                            weight: 1,
                        },
                        KeyWeight {
                            key: sample_r1_key(),
                            weight: 1,
                        },
                    ],
                    accounts: Vec::new(),
                    waits: Vec::new(),
                },
                last_used_us: 0,
                linked_actions: Vec::new(),
            }],
        })
    }

    fn get_account_details(&self, query: &AccountDetailsQuery) -> Result<AccountDetails, ApiError> {
        Ok(AccountDetails {
            info: self.get_account(query.account)?,
            eosio_any_linked_actions: Vec::new(),
            system: AccountSystemRows {
                eosio_abi: self.abi_bin.clone(),
                core_symbol: 0,
                core_token_row: None,
                total_resources: Some(self.userres_row_bin.clone()),
                self_delegated_bandwidth: None,
                refund_request: None,
                voter_info: None,
                rex_info: None,
            },
            subjective_cpu_bill_limit:
                antelope_node::account_system_rows::zero_subjective_cpu_bill_limit(),
        })
    }

    fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
        Ok(self.abi_bin.clone())
    }

    fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
        Ok(Checksum256::ZERO)
    }

    fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
        Ok(RawCodeAndAbi {
            account_name: account,
            code_hash: Checksum256::ZERO,
            vm_type: 0,
            vm_version: 0,
            wasm: Vec::new(),
            abi: self.abi_bin.clone(),
        })
    }

    fn get_table_rows_raw(&self, _req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        Ok(TableRowsRawResult {
            rows: vec![RawTableRow {
                primary_key: 0,
                payer: Name::from_str("eosio").unwrap(),
                data: self.global_row_bin.clone(),
            }],
            more: false,
            next_key: String::new(),
        })
    }

    fn get_table_by_scope(
        &self,
        req: &TableByScopeRequest,
    ) -> Result<TableByScopeResult, ApiError> {
        let guard = self.state.lock().unwrap();
        query_table_by_scope(&guard, req, None)
    }

    fn get_table_by_scope_with_time_limit(
        &self,
        req: &TableByScopeRequest,
        time_limit: Option<Duration>,
    ) -> Result<TableByScopeResult, ApiError> {
        let guard = self.state.lock().unwrap();
        query_table_by_scope(&guard, req, time_limit)
    }

    fn get_producer_schedule(&self) -> Result<ProducerScheduleInfo, ApiError> {
        let guard = self.state.lock().unwrap();
        query_producer_schedule_from_bootstrap(&self.bootstrap, &guard)
    }

    fn get_finalizer_info(&self) -> Result<FinalizerInfoResult, ApiError> {
        let mut info = query_finalizer_info_from_bootstrap(&self.bootstrap);
        info.last_tracked_votes = self.votes.clone();
        Ok(info)
    }

    fn get_activated_protocol_features(
        &self,
        req: &ActivatedProtocolFeaturesRequest,
    ) -> Result<ActivatedProtocolFeaturesResult, ApiError> {
        let guard = self.state.lock().unwrap();
        query_activated_protocol_features(&guard, req)
    }

    fn get_currency_balance(
        &self,
        _code: Name,
        _account: Name,
        _symbol_filter: Option<&str>,
    ) -> Result<Vec<antelope_chain::Asset>, ApiError> {
        Ok(Vec::new())
    }

    fn get_currency_stats(
        &self,
        _code: Name,
        _symbol: &str,
    ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
        Ok(BTreeMap::new())
    }

    fn get_producers_raw(
        &self,
        _req: &ProducersQueryRequest,
    ) -> Result<ProducersQueryResult, ApiError> {
        Ok(ProducersQueryResult::default())
    }

    fn get_required_keys(
        &self,
        _trx: &Transaction,
        available_keys: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        Ok(available_keys.to_vec())
    }

    fn push_transaction(
        &self,
        _packed_trx: &PackedTransaction,
        _read_only: bool,
    ) -> Result<TransactionTrace, ApiError> {
        Err(ApiError::BadRequest("not used".into()))
    }
}

#[tokio::test]
async fn issue6_and_issue7_alcor_vs_vaulta_timing_and_spring_value_formats() {
    let client = reqwest::Client::new();

    // 1. Alcor Testnet (2025-01-01 epoch, 200 ms slot)
    let alcor_svc = Arc::new(SpringParityService::new(ALCOR_TIMING));
    let alcor_srv = HttpApiServer::bind(
        HttpApiConfig::new("127.0.0.1:0".parse().unwrap()),
        alcor_svc,
    )
    .await
    .unwrap();
    let alcor_base = format!("http://{}", alcor_srv.local_addr());

    let tbl: Value = client
        .post(format!("{alcor_base}/v1/chain/get_table_rows"))
        .json(&json!({ "code": "eosio", "scope": "eosio", "table": "global", "json": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let row = &tbl["rows"][0];

    // Issue #6 exact Boni repro on Alcor
    assert_eq!(
        row["last_producer_schedule_update"],
        "2026-12-10T11:38:54.200"
    );
    assert_eq!(row["last_name_close"], "2025-01-01T00:00:00.000");
    assert_eq!(row["nested"]["inner_ts"], "2026-12-10T11:38:54.200");
    assert_eq!(row["nested"]["opt_ts"], "2025-01-01T00:00:00.000");
    assert_eq!(
        row["nested"]["arr_ts"],
        json!(["2025-01-01T00:00:00.000", "2026-12-10T11:38:54.200"])
    );

    // Issue #7a: lowercase hex for bytes/checksum256, untouched string field
    assert_eq!(row["raw_bytes"], "deadbeefcafe");
    assert_eq!(
        row["hash256"],
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(row["upper_label"], "KEEP_UPPERCASE_HEX_DEADBEEF");

    // Issue #7b: 64-bit int threshold & fixed-17 float64 string
    assert_eq!(row["small_i64"], json!(8192));
    assert_eq!(row["big_i64"], json!("5000000000"));
    assert_eq!(row["small_u64"], json!(4_294_967_295u64));
    assert_eq!(row["big_u64"], json!("4294967296"));
    assert_eq!(row["weight"], json!("2.50000000000000000"));

    // Issue #7c: legacy EOS... for K1, PUB_R1_ for R1
    let k1_str = row["k1_key"].as_str().unwrap();
    let r1_str = row["r1_key"].as_str().unwrap();
    assert!(k1_str.starts_with("EOS"), "expected EOS..., got {k1_str}");
    assert!(
        r1_str.starts_with("PUB_R1_"),
        "expected PUB_R1_..., got {r1_str}"
    );
    assert_eq!(parse_wire_public_key(k1_str).unwrap(), sample_k1_key());

    // abi_json_to_bin <-> abi_bin_to_json honors Alcor timing + lowercase hex
    let j2b: Value = client
        .post(format!("{alcor_base}/v1/chain/abi_json_to_bin"))
        .json(&json!({
            "code": "eosio",
            "action": "setts",
            "args": { "when": "2026-12-10T11:38:54.200", "tag": "ABCDEF" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let binargs = j2b["binargs"].as_str().unwrap();
    let b2j: Value = client
        .post(format!("{alcor_base}/v1/chain/abi_bin_to_json"))
        .json(&json!({ "code": "eosio", "action": "setts", "binargs": binargs }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(b2j["args"]["when"], "2026-12-10T11:38:54.200");
    assert_eq!(b2j["args"]["tag"], "abcdef");

    // get_account: consistent 64-bit formatting, legacy EOS... K1 key, Alcor timing in system rows
    let acct: Value = client
        .post(format!("{alcor_base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "alice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(acct["ram_quota"], json!("5000000000"));
    assert_eq!(acct["net_weight"], json!(10_000));
    assert_eq!(acct["cpu_weight"], json!("-5000000000"));
    assert_eq!(acct["ram_usage"], json!(4096));
    assert_eq!(acct["net_limit"]["used"], json!(128));
    assert_eq!(acct["net_limit"]["available"], json!("5000000000"));
    assert_eq!(acct["net_limit"]["max"], json!("5000000128"));
    assert_eq!(acct["total_resources"]["ram_bytes"], json!(16384));
    assert_eq!(
        acct["total_resources"]["updated_at"],
        "2026-12-10T11:38:54.200"
    );
    assert_eq!(
        acct["permissions"][0]["required_auth"]["keys"][0]["key"],
        k1_str
    );
    assert_eq!(
        acct["permissions"][0]["required_auth"]["keys"][1]["key"],
        r1_str
    );

    // get_info: consistent 64-bit threshold formatting
    let info: Value = client
        .get(format!("{alcor_base}/v1/chain/get_info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["total_cpu_weight"], json!("5000000000"));
    assert_eq!(info["total_net_weight"], json!(1_000));

    // 2. Vaulta/EOS default timing (2000-01-01 epoch, 500 ms slot) stays bit-identical!
    let vaulta_svc = Arc::new(SpringParityService::new(VAULTA_TIMING));
    let vaulta_srv = HttpApiServer::bind(
        HttpApiConfig::new("127.0.0.1:0".parse().unwrap()),
        vaulta_svc,
    )
    .await
    .unwrap();
    let vaulta_base = format!("http://{}", vaulta_srv.local_addr());

    let v_tbl: Value = client
        .post(format!("{vaulta_base}/v1/chain/get_table_rows"))
        .json(&json!({ "code": "eosio", "scope": "eosio", "table": "global", "json": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let v_row = &v_tbl["rows"][0];
    assert_eq!(
        v_row["last_producer_schedule_update"],
        "2004-11-06T05:07:15.500"
    );
    assert_eq!(v_row["last_name_close"], "2000-01-01T00:00:00.000");

    alcor_srv.wait_stopped().await.unwrap();
    vaulta_srv.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn issue8_get_block_decodes_savanna_extensions_and_get_raw_block_stays_raw() {
    let svc = Arc::new(SpringParityService::new(ALCOR_TIMING));
    let srv = HttpApiServer::bind(HttpApiConfig::new("127.0.0.1:0".parse().unwrap()), svc)
        .await
        .unwrap();
    let base = format!("http://{}", srv.local_addr());
    let client = reqwest::Client::new();

    // Block 100 has all known Spring extensions + unknown header tag 99 + unknown block tag 77.
    let blk: Value = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": 100 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    assert_eq!(
        blk["new_protocol_features"][0]["feature_digest"],
        ProtocolFeature::Savanna.default_digest().to_string()
    );
    assert_eq!(blk["new_producer_schedule"]["version"], 3);
    assert_eq!(
        blk["new_producer_schedule"]["producers"][0]["producer_name"],
        "bpa"
    );
    assert_eq!(
        blk["new_producer_schedule"]["producers"][0]["authority"][0],
        0
    );
    assert!(
        blk["new_producer_schedule"]["producers"][0]["authority"][1]["keys"][0]["key"]
            .as_str()
            .unwrap()
            .starts_with("EOS")
    );

    assert_eq!(blk["finality_extension"]["qc_claim"]["block_num"], 99);
    assert_eq!(blk["finality_extension"]["qc_claim"]["is_strong_qc"], true);
    assert_eq!(
        blk["finality_extension"]["new_finalizer_policy_diff"]["generation"],
        8
    );
    assert!(
        blk["finality_extension"]["new_finalizer_policy_diff"]["finalizers_diff"]["insert_indexes"]
            [0][1]["public_key"]
            .as_str()
            .unwrap()
            .starts_with("PUB_BLS_")
    );
    assert_eq!(
        blk["finality_extension"]["new_proposer_policy_diff"]["proposal_time"],
        "2026-12-10T11:38:54.200"
    );

    assert!(
        blk["additional_signatures"]["signatures"][0]
            .as_str()
            .unwrap()
            .starts_with("SIG_K1_")
    );
    assert_eq!(blk["qc_extension"]["qc"]["block_num"], 99);
    assert_eq!(
        blk["qc_extension"]["qc"]["active_policy_sig"]["strong_votes"],
        "101"
    );
    assert!(
        blk["qc_extension"]["qc"]["active_policy_sig"]
            .get("weak_votes")
            .is_none()
    );
    assert!(
        blk["qc_extension"]["qc"]["active_policy_sig"]["sig"]
            .as_str()
            .unwrap()
            .starts_with("SIG_BLS_")
    );
    assert_eq!(
        blk["qc_extension"]["qc"]["pending_policy_sig"]["weak_votes"],
        "010"
    );

    // Unknown tags fall back cleanly to [tag, hex]
    assert_eq!(blk["header_extensions"], json!([[99, "cafe"]]));
    assert_eq!(blk["block_extensions"], json!([[77, "babe"]]));

    // Block 101 has only known extensions -> raw header_extensions / block_extensions omitted!
    let blk101: Value = client
        .post(format!("{base}/v1/chain/get_block"))
        .json(&json!({ "block_num_or_id": 101 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(blk101.get("header_extensions").is_none(), "{blk101}");
    assert!(blk101.get("block_extensions").is_none(), "{blk101}");
    assert_eq!(blk101["finality_extension"]["qc_claim"]["block_num"], 99);
    assert_eq!(blk101["qc_extension"]["qc"]["block_num"], 99);

    // get_raw_block preserves raw [tag, hex] arrays for every extension!
    let raw101: Value = client
        .post(format!("{base}/v1/chain/get_raw_block"))
        .json(&json!({ "block_num_or_id": 101 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(raw101["header_extensions"].as_array().unwrap().len(), 3);
    assert_eq!(raw101["block_extensions"].as_array().unwrap().len(), 2);
    assert!(raw101.get("finality_extension").is_none());
    assert!(raw101.get("qc_extension").is_none());

    srv.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn issue9_four_new_spring_chain_endpoints_and_supported_apis() {
    let svc = Arc::new(SpringParityService::new(ALCOR_TIMING));
    let srv = HttpApiServer::bind(HttpApiConfig::new("127.0.0.1:0".parse().unwrap()), svc)
        .await
        .unwrap();
    let base = format!("http://{}", srv.local_addr());
    let client = reqwest::Client::new();

    // 0. get_supported_apis lists all 4 new endpoints
    let apis: Value = client
        .get(format!("{base}/v1/node/get_supported_apis"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let list = apis["apis"].as_array().unwrap();
    for route in [
        "/v1/chain/get_table_by_scope",
        "/v1/chain/get_producer_schedule",
        "/v1/chain/get_finalizer_info",
        "/v1/chain/get_activated_protocol_features",
    ] {
        assert!(list.iter().any(|v| v == route), "missing {route} in {apis}");
    }

    // 1. POST /v1/chain/get_table_by_scope: forward pagination, table filter, reverse
    let page1: Value = client
        .post(format!("{base}/v1/chain/get_table_by_scope"))
        .json(&json!({ "code": "eosio.token", "limit": 2 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page1["rows"].as_array().unwrap().len(), 2);
    assert_eq!(page1["rows"][0]["scope"], "alice");
    assert_eq!(page1["rows"][0]["table"], "accounts");
    assert_eq!(page1["rows"][0]["payer"], "alice");
    assert_eq!(page1["rows"][0]["count"], 2);
    assert_eq!(page1["rows"][1]["scope"], "bob");
    assert_eq!(page1["more"], "bob");

    let filtered: Value = client
        .post(format!("{base}/v1/chain/get_table_by_scope"))
        .json(&json!({ "code": "eosio.token", "table": "accounts", "reverse": true }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let scopes: Vec<&str> = filtered["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["scope"].as_str().unwrap())
        .collect();
    assert_eq!(scopes, vec!["carol", "bob", "alice"]);
    assert_eq!(filtered["more"], "");

    // 2. GET / POST /v1/chain/get_producer_schedule
    let sched: Value = client
        .post(format!("{base}/v1/chain/get_producer_schedule"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sched["active"]["version"], 3);
    assert_eq!(sched["active"]["producers"][0]["producer_name"], "bpa");
    assert_eq!(sched["active"]["producers"][0]["authority"][0], 0);
    assert!(
        sched["active"]["producers"][0]["authority"][1]["keys"][0]["key"]
            .as_str()
            .unwrap()
            .starts_with("EOS")
    );
    assert_eq!(sched["pending"]["version"], 4);
    assert_eq!(sched["pending"]["producers"].as_array().unwrap().len(), 2);
    assert!(sched["proposed"].is_null());

    // 3. GET / POST /v1/chain/get_finalizer_info
    let fin: Value = client
        .get(format!("{base}/v1/chain/get_finalizer_info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fin["active_finalizer_policy"]["generation"], 7);
    assert_eq!(fin["active_finalizer_policy"]["threshold"], json!(2));
    assert!(
        fin["active_finalizer_policy"]["finalizers"][0]["public_key"]
            .as_str()
            .unwrap()
            .starts_with("PUB_BLS_")
    );
    assert_eq!(fin["pending_finalizer_policy"]["generation"], 8);
    assert_eq!(
        fin["pending_finalizer_policy"]["threshold"],
        json!("5000000000")
    );
    // Votes sorted by description ("fin-alpha" before "fin-beta") and Alcor timestamp applied
    assert_eq!(fin["last_tracked_votes"][0]["description"], "fin-alpha");
    assert_eq!(
        fin["last_tracked_votes"][0]["voted_for_block_timestamp"],
        "2025-01-01T00:00:00.000"
    );
    assert_eq!(fin["last_tracked_votes"][1]["description"], "fin-beta");
    assert_eq!(
        fin["last_tracked_votes"][1]["voted_for_block_timestamp"],
        "2026-12-10T11:38:54.200"
    );

    // 4. POST /v1/chain/get_activated_protocol_features (full, search_by_block_num, reverse, limit+more)
    let feats: Value = client
        .post(format!("{base}/v1/chain/get_activated_protocol_features"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = feats["activated_protocol_features"].as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert!(feats.get("more").is_none());
    assert_eq!(arr[0]["activation_ordinal"], 0);
    assert_eq!(arr[0]["activation_block_num"], 1);
    assert_eq!(arr[0]["protocol_feature_type"], "builtin");
    assert_eq!(
        arr[0]["specification"][0],
        json!({ "name": "builtin_feature_codename", "value": "PREACTIVATE_FEATURE" })
    );
    assert_eq!(
        arr[1]["specification"][0],
        json!({ "name": "builtin_feature_codename", "value": "SAVANNA" })
    );
    assert_eq!(
        arr[2]["specification"][0],
        json!({ "name": "builtin_feature_codename", "value": "ALCOR_MLDSA_VERIFY" })
    );

    // Paginate by block_num with reverse + limit
    let paged: Value = client
        .post(format!("{base}/v1/chain/get_activated_protocol_features"))
        .json(&json!({
            "lower_bound": 10,
            "upper_bound": 30,
            "search_by_block_num": true,
            "reverse": true,
            "limit": 1
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        paged["activated_protocol_features"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        paged["activated_protocol_features"][0]["activation_block_num"],
        25
    );
    assert_eq!(paged["more"], 10);

    // FC string and numeric flags select the same rows and continuation as native booleans.
    for (endpoint, params, expected) in [
        (
            "get_table_by_scope",
            json!({ "code": "eosio.token", "table": "accounts", "reverse": "true" }),
            filtered,
        ),
        (
            "get_activated_protocol_features",
            json!({
                "lower_bound": 10, "upper_bound": 30, "limit": 1,
                "search_by_block_num": 1, "reverse": -0.5
            }),
            paged,
        ),
    ] {
        let response: Value = client
            .post(format!("{base}/v1/chain/{endpoint}"))
            .json(&params)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(response, expected, "{endpoint}: {params}");
    }

    srv.wait_stopped().await.unwrap();
}

#[tokio::test]
async fn spring_formatting_parity_bool_float64_idle_usage_and_block_header_state() {
    use antelope_chain::{get_account_info, get_table_rows_raw};
    use antelope_state::Float64Key;
    use antelope_state::types::{
        AccountRow, ElasticLimitParameters, Ratio, ResourceLimitsConfigRow, ResourceLimitsRow,
        ResourceLimitsStateRow, ResourceUsageRow, UsageAccumulator,
    };

    const SPRING_PARITY_ABI: &str = r#"{
        "version": "eosio::abi/1.1",
        "types": [],
        "structs": [
            {
                "name": "producer_info",
                "base": "",
                "fields": [
                    { "name": "owner", "type": "name" },
                    { "name": "total_votes", "type": "float64" },
                    { "name": "is_active", "type": "bool" }
                ]
            },
            {
                "name": "voter_info",
                "base": "",
                "fields": [
                    { "name": "owner", "type": "name" },
                    { "name": "is_proxy", "type": "bool" }
                ]
            },
            {
                "name": "setflag",
                "base": "",
                "fields": [
                    { "name": "enabled", "type": "bool" },
                    { "name": "backup", "type": "bool" }
                ]
            }
        ],
        "actions": [
            { "name": "setflag", "type": "setflag", "ricardian_contract": "" }
        ],
        "tables": [
            { "name": "producers", "index_type": "i64", "key_names": [], "key_types": [], "type": "producer_info" },
            { "name": "voters", "index_type": "i64", "key_names": [], "key_types": [], "type": "voter_info" }
        ],
        "ricardian_clauses": [],
        "error_messages": [],
        "abi_extensions": [],
        "variants": []
    }"#;

    struct VaultaFormattingService {
        base: SpringParityService,
        abi_bin: Vec<u8>,
        state: Mutex<ChainState<MemBackend>>,
        head_slot: BlockSlot,
        head_time_us: i64,
    }

    impl ChainApiService for VaultaFormattingService {
        fn timing_spec(&self) -> TimingSpec {
            VAULTA_TIMING
        }

        fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
            self.base.get_info()
        }

        fn get_signed_block(&self, lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
            match lookup {
                BlockLookup::Num(102) => {
                    let mut prev = [0u8; 32];
                    prev[0..4].copy_from_slice(&101u32.to_be_bytes());
                    Ok(SignedBlock {
                        signed_header: SignedBlockHeader {
                            header: BlockHeader {
                                timestamp: BlockSlot::new(306_065_673),
                                producer: Name::from_str("bpa").unwrap(),
                                confirmed: 0,
                                previous: Checksum256::from_bytes(prev),
                                transaction_mroot: Checksum256::ZERO,
                                action_mroot: Checksum256::ZERO,
                                schedule_version: 2_147_483_648,
                                new_producers: None,
                                header_extensions: Vec::new(),
                            },
                            producer_signature: WireSignature::K1([0x1fu8; 65]),
                        },
                        transactions: Vec::new(),
                        block_extensions: Vec::new(),
                    })
                }
                other => self.base.get_signed_block(other),
            }
        }

        fn get_account(&self, account: Name) -> Result<AccountQueryInfo, ApiError> {
            let guard = self.state.lock().unwrap();
            get_account_info(
                &guard,
                account,
                535_711_965,
                self.head_slot,
                self.head_time_us,
                VAULTA_TIMING,
            )
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::UnknownAccount(account.to_string()))
        }

        fn get_account_details(
            &self,
            query: &AccountDetailsQuery,
        ) -> Result<AccountDetails, ApiError> {
            let info = self.get_account(query.account)?;
            let voter_row = {
                let guard = self.state.lock().unwrap();
                guard
                    .kv_get(
                        Name::from_str("eosio").unwrap().as_u64(),
                        Name::from_str("eosio").unwrap().as_u64(),
                        Name::from_str("voters").unwrap().as_u64(),
                        query.account.as_u64(),
                    )
                    .unwrap()
                    .map(|kv| kv.value)
            };
            Ok(AccountDetails {
                info,
                eosio_any_linked_actions: Vec::new(),
                system: AccountSystemRows {
                    eosio_abi: self.abi_bin.clone(),
                    core_symbol: 0,
                    core_token_row: None,
                    total_resources: None,
                    self_delegated_bandwidth: None,
                    refund_request: None,
                    voter_info: voter_row,
                    rex_info: None,
                },
                subjective_cpu_bill_limit:
                    antelope_node::account_system_rows::zero_subjective_cpu_bill_limit(),
            })
        }

        fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
            Ok(self.abi_bin.clone())
        }

        fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
            Ok(Checksum256::ZERO)
        }

        fn get_raw_code_and_abi(&self, account: Name) -> Result<RawCodeAndAbi, ApiError> {
            Ok(RawCodeAndAbi {
                account_name: account,
                code_hash: Checksum256::ZERO,
                vm_type: 0,
                vm_version: 0,
                wasm: Vec::new(),
                abi: self.abi_bin.clone(),
            })
        }

        fn get_table_rows_raw(
            &self,
            req: &TableRowsRequest,
        ) -> Result<TableRowsRawResult, ApiError> {
            let guard = self.state.lock().unwrap();
            get_table_rows_raw(&guard, req).map_err(ApiError::from)
        }

        fn get_currency_balance(
            &self,
            _code: Name,
            _account: Name,
            _symbol_filter: Option<&str>,
        ) -> Result<Vec<antelope_chain::Asset>, ApiError> {
            Ok(Vec::new())
        }

        fn get_currency_stats(
            &self,
            _code: Name,
            _symbol: &str,
        ) -> Result<BTreeMap<String, CurrencyStats>, ApiError> {
            Ok(BTreeMap::new())
        }

        fn get_producers_raw(
            &self,
            _req: &ProducersQueryRequest,
        ) -> Result<ProducersQueryResult, ApiError> {
            Ok(ProducersQueryResult::default())
        }

        fn get_required_keys(
            &self,
            _trx: &Transaction,
            available_keys: &[WirePublicKey],
        ) -> Result<Vec<WirePublicKey>, ApiError> {
            Ok(available_keys.to_vec())
        }

        fn push_transaction(
            &self,
            _packed_trx: &PackedTransaction,
            _read_only: bool,
        ) -> Result<TransactionTrace, ApiError> {
            Err(ApiError::BadRequest("not used".into()))
        }
    }

    let abi_bin = Abieos::new()
        .abi_json_to_bin(SPRING_PARITY_ABI)
        .expect("compile ABI");
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());

    let eosio = Name::from_str("eosio").unwrap();
    let idle_acct = Name::from_str("wilybench.gm").unwrap();
    let msig_acct = Name::from_str("eosio.msig").unwrap();
    let producers_tbl = Name::from_str("producers").unwrap();
    let voters_tbl = Name::from_str("voters").unwrap();

    // Seed `eosio/producers` with two rows indexed by float64 negative votes (index_position = 2).
    let top_votes = -555_927_869_185_103_953_920.0_f64;
    let first_votes = -600_000_000_000_000_000_000.0_f64;
    let mut handle = AbiHandle::from_bin(&abi_bin).unwrap();
    let bp1 = Name::from_str("bpa").unwrap();
    let bp2 = Name::from_str("bpb").unwrap();
    let row1 = handle
        .json_to_bin(
            "producer_info",
            &json!({ "owner": "bpa", "total_votes": -first_votes, "is_active": true }).to_string(),
        )
        .unwrap();
    let row2 = handle
        .json_to_bin(
            "producer_info",
            &json!({ "owner": "bpb", "total_votes": -top_votes, "is_active": false }).to_string(),
        )
        .unwrap();
    for (pk, votes, data) in [
        (bp1.as_u64(), first_votes, row1),
        (bp2.as_u64(), top_votes, row2),
    ] {
        state
            .kv_store(
                eosio.as_u64(),
                eosio.as_u64(),
                producers_tbl.as_u64(),
                eosio.as_u64(),
                pk,
                &data,
            )
            .unwrap();
        state
            .idx_double_store(
                eosio.as_u64(),
                eosio.as_u64(),
                producers_tbl.as_u64(),
                eosio.as_u64(),
                pk,
                Float64Key::new(votes).unwrap(),
            )
            .unwrap();
    }

    // Seed `eosio/voters` row for `wilybench.gm` with `is_proxy = false` -> must decode as `0`.
    let voter_bin = handle
        .json_to_bin(
            "voter_info",
            &json!({ "owner": "wilybench.gm", "is_proxy": false }).to_string(),
        )
        .unwrap();
    state
        .kv_store(
            eosio.as_u64(),
            eosio.as_u64(),
            voters_tbl.as_u64(),
            eosio.as_u64(),
            idle_acct.as_u64(),
            &voter_bin,
        )
        .unwrap();

    // Seed resource limits state/config + accounts for `get_account` idle vs unlimited checks.
    state
        .put_resource_limits_state(&ResourceLimitsStateRow {
            average_block_net_usage: UsageAccumulator::default(),
            average_block_cpu_usage: UsageAccumulator::default(),
            pending_net_usage: 0,
            pending_cpu_usage: 0,
            total_net_weight: 100,
            total_cpu_weight: 100,
            total_ram_bytes: 100_000,
            virtual_net_limit: 40_000,
            virtual_cpu_limit: 80_000,
        })
        .unwrap();
    state
        .put_resource_limits_config(&ResourceLimitsConfigRow {
            cpu_limit_parameters: ElasticLimitParameters {
                target: 20_000,
                max: 200_000,
                periods: 60,
                max_multiplier: 1_000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1_000,
                    denominator: 999,
                },
            },
            net_limit_parameters: ElasticLimitParameters {
                target: 104_857,
                max: 1_048_576,
                periods: 60,
                max_multiplier: 1_000,
                contract_rate: Ratio {
                    numerator: 99,
                    denominator: 100,
                },
                expand_rate: Ratio {
                    numerator: 1_000,
                    denominator: 999,
                },
            },
            account_cpu_usage_average_window: 1_000,
            account_net_usage_average_window: 1_000,
        })
        .unwrap();

    // `2026-12-06T15:32:49.500` -> slot 1_699_427_139 under Vaulta (2000-01-01 / 500ms)
    let idle_created_slot = 1_699_427_139u32;
    let head_slot = BlockSlot::new(1_700_625_792);
    let head_time_us = VAULTA_TIMING.slot_to_timestamp_us(head_slot).unwrap();
    let msig_used_slot = 1_314_500_000u32;

    for (acct, created, weight, last_ord) in [
        (idle_acct, idle_created_slot, 0i64, 0u32),
        (eosio, 1_163_000_000, -1i64, head_slot.as_u32()),
        (msig_acct, 1_163_200_000, -1i64, msig_used_slot),
    ] {
        state
            .put_account(&AccountRow {
                name: acct.as_u64(),
                creation_date: created,
                abi: Vec::new(),
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: acct.as_u64(),
                net_weight: weight,
                cpu_weight: weight,
                ram_bytes: if weight < 0 { -1 } else { 5_000 },
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: acct.as_u64(),
                net_usage: UsageAccumulator {
                    last_ordinal: last_ord,
                    value_ex: 0,
                    consumed: 0,
                },
                cpu_usage: UsageAccumulator {
                    last_ordinal: last_ord,
                    value_ex: 0,
                    consumed: 0,
                },
                ram_usage: 3_046,
            })
            .unwrap();
    }

    let svc = Arc::new(VaultaFormattingService {
        base: SpringParityService::new(VAULTA_TIMING),
        abi_bin,
        state: Mutex::new(state),
        head_slot,
        head_time_us,
    });
    let srv = HttpApiServer::bind(HttpApiConfig::new("127.0.0.1:0".parse().unwrap()), svc)
        .await
        .unwrap();
    let base = format!("http://{}", srv.local_addr());
    let client = reqwest::Client::new();

    // Item 1 & Item 2: `get_table_rows` ABI `bool` (`is_active: 1`) + `float64` `next_key` (%.17f)
    let page1: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio",
            "scope": "eosio",
            "table": "producers",
            "index_position": 2,
            "key_type": "float64",
            "limit": 1,
            "json": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page1["more"], true);
    assert_eq!(page1["rows"][0]["owner"], "bpa");
    assert_eq!(page1["rows"][0]["is_active"], json!(1));
    assert!(page1["rows"][0]["is_active"].is_u64());
    assert_eq!(
        page1["next_key"],
        "-555927869185103953920.00000000000000000"
    );

    // Follow `next_key` to page 2 and verify `is_active: 0` + matching `total_votes` format.
    let page2: Value = client
        .post(format!("{base}/v1/chain/get_table_rows"))
        .json(&json!({
            "code": "eosio",
            "scope": "eosio",
            "table": "producers",
            "index_position": 2,
            "key_type": "float64",
            "lower_bound": page1["next_key"],
            "limit": 1,
            "json": true
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page2["more"], false);
    assert_eq!(page2["rows"][0]["owner"], "bpb");
    assert_eq!(page2["rows"][0]["is_active"], json!(0));
    assert!(page2["rows"][0]["is_active"].is_u64());
    assert_eq!(
        page2["rows"][0]["total_votes"],
        "555927869185103953920.00000000000000000"
    );

    // Item 1: `abi_json_to_bin` accepts BOTH `true`/`false` AND `0`/`1`, and `abi_bin_to_json`
    // always emits `0`/`1`.
    let from_bools: Value = client
        .post(format!("{base}/v1/chain/abi_json_to_bin"))
        .json(&json!({
            "code": "eosio",
            "action": "setflag",
            "args": { "enabled": true, "backup": false }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let from_ints: Value = client
        .post(format!("{base}/v1/chain/abi_json_to_bin"))
        .json(&json!({
            "code": "eosio",
            "action": "setflag",
            "args": { "enabled": 1, "backup": 0 }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(from_bools["binargs"], "0100");
    assert_eq!(from_ints["binargs"], "0100");

    let decoded_flag: Value = client
        .post(format!("{base}/v1/chain/abi_bin_to_json"))
        .json(&json!({
            "code": "eosio",
            "action": "setflag",
            "binargs": "0100"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(decoded_flag["args"], json!({ "enabled": 1, "backup": 0 }));
    assert!(decoded_flag["args"]["enabled"].is_u64());
    assert!(decoded_flag["args"]["backup"].is_u64());

    // Item 1 + Item 3: `get_account` idle account -> `last_usage_update_time == created`,
    // `voter_info.is_proxy == 0`, `subjective_cpu_bill_limit` stays at epoch.
    let idle_resp: Value = client
        .post(format!("{base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "wilybench.gm" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        idle_resp["net_limit"]["last_usage_update_time"],
        idle_resp["created"]
    );
    assert_eq!(
        idle_resp["cpu_limit"]["last_usage_update_time"],
        idle_resp["created"]
    );
    assert_ne!(
        idle_resp["net_limit"]["last_usage_update_time"],
        "2000-01-01T00:00:00.000"
    );
    assert_eq!(
        idle_resp["subjective_cpu_bill_limit"]["last_usage_update_time"],
        "2000-01-01T00:00:00.000"
    );
    assert_eq!(idle_resp["voter_info"]["is_proxy"], json!(0));
    assert!(idle_resp["voter_info"]["is_proxy"].is_u64());

    // Item 3: `eosio` (unlimited, last updated at head via `onblock`) -> `head_block_time`,
    // `eosio.msig` (unlimited, historical `last_ordinal`) -> preserves its historical timestamp.
    let eosio_resp: Value = client
        .post(format!("{base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "eosio" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(eosio_resp["net_limit"]["used"], -1);
    assert_eq!(
        eosio_resp["net_limit"]["last_usage_update_time"],
        eosio_resp["head_block_time"]
    );
    assert_eq!(
        eosio_resp["cpu_limit"]["last_usage_update_time"],
        eosio_resp["head_block_time"]
    );

    let msig_resp: Value = client
        .post(format!("{base}/v1/chain/get_account"))
        .json(&json!({ "account_name": "eosio.msig" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(msig_resp["net_limit"]["used"], -1);
    assert_ne!(
        msig_resp["net_limit"]["last_usage_update_time"],
        msig_resp["head_block_time"]
    );
    assert_ne!(
        msig_resp["net_limit"]["last_usage_update_time"],
        msig_resp["created"]
    );

    // Item 5: `get_block_header_state` returns all 14 Spring `block_header_state_legacy` fields
    // and extracts `additional_signatures` from block extension ID 2 when present.
    let bhs100: Value = client
        .post(format!("{base}/v1/chain/get_block_header_state"))
        .json(&json!({ "block_num_or_id": 100 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut keys: Vec<&str> = bhs100
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "activated_protocol_features",
            "active_schedule",
            "additional_signatures",
            "block_num",
            "blockroot_merkle",
            "confirm_count",
            "dpos_irreversible_blocknum",
            "dpos_proposed_irreversible_blocknum",
            "header",
            "id",
            "pending_schedule",
            "producer_to_last_implied_irb",
            "producer_to_last_produced",
            "valid_block_signing_authority",
        ]
    );
    assert_eq!(bhs100["block_num"], 100);
    assert_eq!(bhs100["dpos_proposed_irreversible_blocknum"], 0);
    assert_eq!(bhs100["dpos_irreversible_blocknum"], 0);
    assert_eq!(
        bhs100["blockroot_merkle"],
        json!({ "_active_nodes": [], "_node_count": 0 })
    );
    assert_eq!(bhs100["producer_to_last_produced"], json!([]));
    assert_eq!(bhs100["producer_to_last_implied_irb"], json!([]));
    assert_eq!(
        bhs100["valid_block_signing_authority"],
        json!([0, { "threshold": 0, "keys": [] }])
    );
    assert_eq!(bhs100["confirm_count"], json!([]));
    assert_eq!(
        bhs100["active_schedule"],
        json!({ "version": 0, "producers": [] })
    );
    assert_eq!(
        bhs100["pending_schedule"],
        json!({
            "schedule_lib_num": 0,
            "schedule_hash": "0000000000000000000000000000000000000000000000000000000000000000",
            "schedule": { "version": 0, "producers": [] }
        })
    );
    assert!(bhs100["activated_protocol_features"].is_null());
    // `header.new_producers` is omitted when unset (matching Spring `fc::to_variant`).
    assert!(bhs100["header"].get("new_producers").is_none());
    assert!(bhs100["header"]["header_extensions"].is_array());
    // Block 100 carries an AdditionalBlockSignatures extension -> extracted into top-level array.
    let add_sigs_100 = bhs100["additional_signatures"].as_array().unwrap();
    assert_eq!(add_sigs_100.len(), 1);
    assert!(add_sigs_100[0].as_str().unwrap().starts_with("SIG_K1_"));

    // Block 102 has no AdditionalBlockSignatures extension -> empty array.
    let bhs102: Value = client
        .post(format!("{base}/v1/chain/get_block_header_state"))
        .json(&json!({ "block_num_or_id": 102 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bhs102["block_num"], 102);
    assert_eq!(bhs102["additional_signatures"], json!([]));

    srv.wait_stopped().await.unwrap();
}

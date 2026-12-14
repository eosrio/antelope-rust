//! PR 1 node safety gate tests for `ProtocolProfile::UltraV1`:
//! - PR 1 fail-closed startup gate on `antelope-node run`, `replay`, and `shadow`
//! - Mandatory PR 1 follower-only config gate (refuses producer, finalizer, HA, `enable_producer_api`)
//! - Mandatory PR 1 follower-only HTTP gate across all 6 transaction endpoints while preserving read queries
//! - Mandatory PR 1 follower-only P2P speculative transaction admission refusal
//! - Profile-aware `read_view` queries for Ultra protocol features & consensus parameters

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use antelope_chain::{
    AccountQueryInfo, ChainInfoSnapshot, CurrencyStats, ExecutionTier, ProducersQueryRequest,
    ProducersQueryResult, RawCodeAndAbi, TableRowsRawResult, TableRowsRequest, TransactionTrace,
    UltraProtocolFeature,
};
use antelope_node::http_api::{
    ActivatedProtocolFeaturesRequest, ApiError, BlockLookup, ChainApiService, HttpApiConfig,
    HttpApiServer, ULTRA_FOLLOWER_ONLY_TRX_ERROR, check_http_trx_submission_allowed,
};
use antelope_node::node_runtime::{
    NodeRuntime, NodeRuntimeConfig, ULTRA_PR1_STATEFUL_DISABLED_ERROR,
    check_ultra_p2p_speculative_tx_admission, ensure_ultra_follower_config,
};
use antelope_node::p2p_admission::InboundAdmissionConfig;
use antelope_node::producer::ProducerNodeConfig;
use antelope_node::read_view::{
    query_activated_protocol_features_for_profile, query_consensus_parameters_for_profile,
};
use antelope_node::replay::{ReplayBackendKind, ReplayConfig, run_replay};
use antelope_node::shadow::{ShadowConfig, run_shadow};
use antelope_primitives::{
    BlockSlot, ChainSpec, Checksum256, Name, PackedTransaction, ProtocolProfile, SignedBlock,
    TimingSpec, Transaction, WirePublicKey,
};
use antelope_state::types::{
    ActivatedProtocolFeature, ChainConfig, GlobalPropertyRow, ProtocolStateRow, WasmConfig,
};
use antelope_state::{ChainState, ReversibleLimits};

fn ultra_testnet_spec() -> ChainSpec {
    ChainSpec::from_toml_str(include_str!("../../../../specs/ultra-testnet.toml"))
        .expect("valid ultra-testnet spec")
}

struct ReadOnlyMockService;

impl ChainApiService for ReadOnlyMockService {
    fn timing_spec(&self) -> TimingSpec {
        ultra_testnet_spec().timing
    }

    fn get_info(&self) -> Result<ChainInfoSnapshot, ApiError> {
        Ok(ChainInfoSnapshot {
            chain_id: ultra_testnet_spec().network.chain_id,
            head_block_num: 123,
            head_block_id: Checksum256([0x11; 32]),
            head_block_slot: BlockSlot(123),
            head_block_time_us: 1_700_000_000_000_000,
            head_block_producer: Name::from_str("eosio").unwrap(),
            last_irreversible_block_num: 120,
            last_irreversible_block_id: Checksum256([0x10; 32]),
            last_irreversible_block_time_us: Some(1_699_999_998_500_000),
            virtual_block_cpu_limit: 200_000,
            virtual_block_net_limit: 1_048_576,
            block_cpu_limit: 199_900,
            block_net_limit: 1_048_576,
            fork_db_head_block_num: 123,
            fork_db_head_block_id: Checksum256([0x11; 32]),
            earliest_available_block_num: 1,
            total_cpu_weight: 0,
            total_net_weight: 0,
        })
    }

    fn get_signed_block(&self, _lookup: BlockLookup) -> Result<SignedBlock, ApiError> {
        Err(ApiError::UnknownBlock("mock".into()))
    }

    fn get_account(&self, _account: Name) -> Result<AccountQueryInfo, ApiError> {
        Err(ApiError::NotFound("mock".into()))
    }

    fn get_abi_bytes(&self, _account: Name) -> Result<Vec<u8>, ApiError> {
        Ok(Vec::new())
    }

    fn get_code_hash(&self, _account: Name) -> Result<Checksum256, ApiError> {
        Ok(Checksum256::ZERO)
    }

    fn get_raw_code_and_abi(&self, _account: Name) -> Result<RawCodeAndAbi, ApiError> {
        Err(ApiError::NotFound("mock".into()))
    }

    fn get_table_rows_raw(&self, _req: &TableRowsRequest) -> Result<TableRowsRawResult, ApiError> {
        Err(ApiError::NotFound("mock".into()))
    }

    fn get_currency_balance(
        &self,
        _code: Name,
        _account: Name,
        _symbol: Option<&str>,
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
        Err(ApiError::NotFound("mock".into()))
    }

    fn get_required_keys(
        &self,
        _trx: &Transaction,
        _available: &[WirePublicKey],
    ) -> Result<Vec<WirePublicKey>, ApiError> {
        Ok(Vec::new())
    }

    fn push_transaction(
        &self,
        _trx: &PackedTransaction,
        _allow_speculative: bool,
    ) -> Result<TransactionTrace, ApiError> {
        Err(ApiError::Internal("should be blocked by HTTP gate".into()))
    }
}

fn minimal_runtime_config(spec: ChainSpec, data_dir: PathBuf) -> NodeRuntimeConfig {
    let chain_id = spec.network.chain_id;
    NodeRuntimeConfig {
        spec,
        chain_id,
        allow_chain_id_override: false,
        snapshot: None,
        genesis_json: None,
        genesis_finalizer_keys: Vec::new(),
        reset_from_snapshot: false,
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        data_dir,
        redb_path: None,
        mdbx_path: None,
        engine: ExecutionTier::Wasmi,
        p2p_listen: None,
        p2p_peers: Vec::new(),
        p2p_suppress_tx_gossip: false,
        p2p_tx_isolated_peers: Vec::new(),
        http_listen: None,
        ship_listen: None,
        ship_dir: None,
        monitor_listen: None,
        deep_api: None,
        wormdb: None,
        state_commitment_hook: false,
        finality_data_history: false,
        ship_retain_blocks: 64,
        snapshot_dir: None,
        snapshot_interval_blocks: None,
        enable_admin_snapshot_api: false,
        io_timeout: Duration::from_secs(5),
        max_frame_bytes: 16 * 1024 * 1024,
        sync_batch_size: 100,
        contracts_console: false,
        p2p_keepalive_interval: Duration::from_secs(10),
        p2p_inbound_admission: InboundAdmissionConfig::default(),
        vote_threads: 0,
    }
}

#[test]
fn ultra_follower_config_gate_refuses_producer_finalizer_ha_and_producer_api() {
    // Clean follower-only config passes.
    let base = ProducerNodeConfig::default();
    ensure_ultra_follower_config(&base, 0, false).expect("clean follower config must pass");

    // Producer account configured -> rejected.
    let mut with_prod = base.clone();
    with_prod
        .producer_names
        .push(Name::from_str("eosio").unwrap());
    let err = ensure_ultra_follower_config(&with_prod, 0, false)
        .expect_err("producer_names must fail")
        .to_string();
    assert!(err.contains(ULTRA_FOLLOWER_ONLY_TRX_ERROR));

    // Producer API enabled -> rejected.
    let mut with_api = base.clone();
    with_api.enable_producer_api = true;
    assert!(ensure_ultra_follower_config(&with_api, 0, false).is_err());

    // Finalizer key count > 0 -> rejected.
    assert!(ensure_ultra_follower_config(&base, 1, false).is_err());

    // BLS finalizer provider string -> rejected.
    let mut with_bls = base.clone();
    with_bls
        .signature_providers
        .push("PUB_BLS_abc=KEY:PVT_BLS_def".into());
    assert!(ensure_ultra_follower_config(&with_bls, 0, false).is_err());

    // Non-BLS (K1) signature provider string -> rejected.
    let mut with_k1 = base.clone();
    with_k1
        .signature_providers
        .push("EOS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5So8BhtHuGYqET5GDW5CV=KEY:5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3".into());
    assert!(ensure_ultra_follower_config(&with_k1, 0, false).is_err());

    // External signature provider file -> rejected (could load K1 or BLS keys).
    let mut with_file = base.clone();
    with_file.signature_provider_file = Some(PathBuf::from("providers.conf"));
    assert!(ensure_ultra_follower_config(&with_file, 0, false).is_err());

    // HA mesh configuration -> rejected.
    let mut with_ha_mesh = base.clone();
    with_ha_mesh.ha_mesh = Some(
        serde_json::from_value(serde_json::json!({
            "enabled": true,
            "node_id": "node-1",
            "listen": "127.0.0.1:19443",
            "identity_key_file": "id.key",
            "state_file": "ha_state.dat"
        }))
        .expect("valid HaMeshConfig"),
    );
    assert!(ensure_ultra_follower_config(&with_ha_mesh, 0, false).is_err());

    // HA threshold signer -> rejected.
    assert!(ensure_ultra_follower_config(&base, 0, true).is_err());
}

#[test]
fn ultra_p2p_and_http_tx_admission_helpers_fail_closed_while_spring_passes() {
    assert!(check_http_trx_submission_allowed(ProtocolProfile::Spring).is_ok());
    let http_err = check_http_trx_submission_allowed(ProtocolProfile::UltraV1)
        .expect_err("UltraV1 HTTP tx must fail closed")
        .to_string();
    assert!(http_err.contains(ULTRA_FOLLOWER_ONLY_TRX_ERROR));

    assert!(check_ultra_p2p_speculative_tx_admission(ProtocolProfile::Spring).is_ok());
    let p2p_err = check_ultra_p2p_speculative_tx_admission(ProtocolProfile::UltraV1)
        .expect_err("UltraV1 P2P tx must fail closed")
        .to_string();
    assert!(p2p_err.contains(ULTRA_FOLLOWER_ONLY_TRX_ERROR));
}

#[tokio::test]
async fn ultra_http_server_refuses_all_six_tx_endpoints_and_allows_read_only_queries() {
    let mut cfg = HttpApiConfig::new("127.0.0.1:0".parse::<SocketAddr>().unwrap());
    cfg.protocol_profile = ProtocolProfile::UltraV1;
    let server = HttpApiServer::bind(cfg, std::sync::Arc::new(ReadOnlyMockService))
        .await
        .expect("bind http server");
    let base = format!("http://{}", server.local_addr());
    let client = reqwest::Client::new();

    // Read-only chain query (`get_info`) stays enabled!
    let info_resp = client
        .get(format!("{base}/v1/chain/get_info"))
        .send()
        .await
        .expect("get_info request");
    assert_eq!(info_resp.status().as_u16(), 200);
    let info_json: serde_json::Value = info_resp.json().await.expect("json");
    assert_eq!(info_json["head_block_num"], 123);

    // All 6 transaction endpoints MUST fail closed with the follower-only error!
    let tx_endpoints = [
        ("/v1/chain/push_transaction", "{}"),
        ("/v1/chain/push_transactions", "[]"),
        ("/v1/chain/send_transaction", "{}"),
        ("/v1/chain/send_transaction2", "{}"),
        ("/v1/chain/compute_transaction", "{}"),
        ("/v1/chain/send_read_only_transaction", "{}"),
    ];
    for (path, body) in tx_endpoints {
        let resp = client
            .post(format!("{base}{path}"))
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST {path} failed: {e}"));
        assert_eq!(
            resp.status().as_u16(),
            403,
            "POST {path} must fail closed under UltraV1"
        );
        let text = resp.text().await.unwrap();
        assert!(
            text.contains(ULTRA_FOLLOWER_ONLY_TRX_ERROR),
            "POST {path} missing follower-only message, got: {text}"
        );
    }

    server.shutdown();
}

#[tokio::test]
async fn ultra_pr1_stateful_run_replay_and_shadow_fail_closed_at_startup() {
    let spec = ultra_testnet_spec();
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. `antelope-node run` (`NodeRuntime::start`) fails closed with actionable PR 1 message.
    let run_cfg = minimal_runtime_config(spec.clone(), dir.path().join("run-data"));
    let run_err = match NodeRuntime::start(run_cfg).await {
        Ok(_) => panic!("NodeRuntime::start must fail closed under UltraV1 in PR 1"),
        Err(e) => e.to_string(),
    };
    assert!(
        run_err.contains(ULTRA_PR1_STATEFUL_DISABLED_ERROR),
        "unexpected run error: {run_err}"
    );

    // 1b. `NodeRuntime::start_with_producer` with producer enabled fails with follower-only error.
    let run_cfg_prod = minimal_runtime_config(spec.clone(), dir.path().join("run-prod-data"));
    let mut prod_cfg = ProducerNodeConfig::default();
    prod_cfg
        .producer_names
        .push(Name::from_str("eosio").unwrap());
    let prod_err = match NodeRuntime::start_with_producer(run_cfg_prod, prod_cfg).await {
        Ok(_) => panic!("producer startup must fail closed under UltraV1"),
        Err(e) => e.to_string(),
    };
    assert!(
        prod_err.contains(ULTRA_FOLLOWER_ONLY_TRX_ERROR),
        "unexpected producer error: {prod_err}"
    );

    // 2. `antelope-node replay` (`run_replay`) fails closed.
    let replay_cfg = ReplayConfig {
        spec: spec.clone(),
        chain_id: spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: "dummy.bin".into(),
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        redb_path: None,
        mdbx_path: None,
        temp_dir: None,
        snapshot_sort_memory_mb: None,
        engine: ExecutionTier::Wasmi,
        source: None,
        max_blocks: Some(0),
        end_block: None,
        export_snapshot: None,
        compare_snapshot: None,
        strict_code_meta: false,
        deltas_out: None,
        verify_ship_deltas: None,
        json_report: None,
        timeout: Duration::from_secs(5),
        max_frame_bytes: 16 * 1024 * 1024,
        sync_batch_size: 100,
        max_rpc_response_bytes: None,
        contracts_console: false,
    };
    let replay_err = run_replay(replay_cfg)
        .await
        .expect_err("run_replay must fail closed under UltraV1 in PR 1")
        .to_string();
    assert!(
        replay_err.contains(ULTRA_PR1_STATEFUL_DISABLED_ERROR),
        "unexpected replay error: {replay_err}"
    );

    // 3. `antelope-node shadow` (`run_shadow`) fails closed.
    let shadow_cfg = ShadowConfig {
        spec: spec.clone(),
        chain_id: spec.network.chain_id,
        allow_chain_id_override: false,
        snapshot: "dummy.bin".into(),
        snapshot_sha256: None,
        allow_insecure_http: false,
        backend: ReplayBackendKind::Mem,
        redb_path: None,
        mdbx_path: None,
        temp_dir: None,
        engine: ExecutionTier::Wasmi,
        p2p_peer: "127.0.0.1:9876".into(),
        reference_rpc: "http://127.0.0.1:8888".into(),
        max_blocks: Some(1),
        end_block: None,
        check_every_n_blocks: 1,
        check_accounts: Vec::new(),
        check_currency_code: "eosio.token".into(),
        check_currency_symbol: None,
        check_tables: Vec::new(),
        require_tip_state_match: true,
        export_snapshot: None,
        json_report: None,
        timeout: Duration::from_secs(5),
        max_frame_bytes: 16 * 1024 * 1024,
        sync_batch_size: 100,
        max_rpc_response_bytes: None,
        contracts_console: false,
    };
    let shadow_err = run_shadow(shadow_cfg)
        .await
        .expect_err("run_shadow must fail closed under UltraV1 in PR 1")
        .to_string();
    assert!(
        shadow_err.contains(ULTRA_PR1_STATEFUL_DISABLED_ERROR),
        "unexpected shadow error: {shadow_err}"
    );
}

#[tokio::test]
async fn node_runtime_refuses_reopening_wire_persisted_state_under_spring_profile() {
    use antelope_state::{DurabilityMode, RedbBackend, StorageSlot};
    use std::sync::Arc;

    let spring_spec = ChainSpec::from_toml_str(
        r#"
[network]
name = "spring-profile-guard-test"
chain_id = "1111111111111111111111111111111111111111111111111111111111111111"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"
"#,
    )
    .expect("valid spring spec");

    let dir = tempfile::tempdir().expect("tempdir");
    let redb_path = dir.path().join("state.redb");
    {
        let backend =
            Arc::new(RedbBackend::open_or_create(&redb_path, DurabilityMode::Durable).unwrap());
        let mut state = ChainState::with_backend(backend, ReversibleLimits::default());
        // Simulate an unlabeled Wire-imported store (`wire_block_state:v1` present without explicit tag).
        state
            .put_slot_slice(
                StorageSlot::SnapshotMeta,
                b"wire_block_state:v1",
                vec![1, 2, 3],
            )
            .unwrap();
        state.flush_uncommitted_to_finalized().unwrap();
    }

    let mut cfg = minimal_runtime_config(spring_spec, dir.path().to_path_buf());
    cfg.backend = ReplayBackendKind::Redb;
    cfg.redb_path = Some(redb_path);

    let err = match NodeRuntime::start(cfg).await {
        Ok(_) => panic!("Spring NodeRuntime must refuse opening a Wire-populated persistent DB"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("protocol profile verification") && err.contains("wire_sysio_v1"),
        "unexpected mismatch error: {err}"
    );
}

#[test]
fn ultra_read_view_queries_resolve_ultra_features_and_consensus_parameters() {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    state
        .put_global_property(&GlobalPropertyRow {
            configuration: ChainConfig::default(),
            wasm_configuration: WasmConfig::default(),
            chain_id: *ultra_testnet_spec().network.chain_id.as_bytes(),
            ..GlobalPropertyRow::default()
        })
        .unwrap();
    state
        .put_protocol_state(&ProtocolStateRow {
            activated_protocol_features: vec![
                ActivatedProtocolFeature {
                    feature_digest: *UltraProtocolFeature::AssertCodeNameWhatMessage
                        .default_digest()
                        .as_bytes(),
                    activation_block_num: 10,
                },
                ActivatedProtocolFeature {
                    feature_digest: *UltraProtocolFeature::ActionReturnValue
                        .default_digest()
                        .as_bytes(),
                    activation_block_num: 20,
                },
                ActivatedProtocolFeature {
                    feature_digest: *UltraProtocolFeature::ConfigurableWasmLimits
                        .default_digest()
                        .as_bytes(),
                    activation_block_num: 30,
                },
            ],
            preactivated_protocol_features: vec![],
            whitelisted_intrinsics: vec![],
            num_supported_key_types: 3,
        })
        .unwrap();

    let params = query_consensus_parameters_for_profile(&state, ProtocolProfile::UltraV1).unwrap();
    assert!(params.action_return_value_active);
    assert!(params.wasm_config.is_some());

    // Spring profile does NOT recognize Ultra's shifted ACTION_RETURN_VALUE / WASM_LIMITS2 digests!
    let spring_params =
        query_consensus_parameters_for_profile(&state, ProtocolProfile::Spring).unwrap();
    assert!(!spring_params.action_return_value_active);
    assert!(spring_params.wasm_config.is_none());

    let res = query_activated_protocol_features_for_profile(
        &state,
        &ActivatedProtocolFeaturesRequest {
            lower_bound: None,
            upper_bound: None,
            limit: u32::MAX,
            search_by_block_num: false,
            reverse: false,
        },
        ProtocolProfile::UltraV1,
    )
    .unwrap();
    assert_eq!(res.activated_protocol_features.len(), 3);
    assert_eq!(
        res.activated_protocol_features[0].specification,
        vec![(
            "builtin_feature_codename".to_owned(),
            "ASSERT_CODE_NAME_WHAT_MESSAGE".to_owned()
        )]
    );
}

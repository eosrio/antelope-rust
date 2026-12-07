//! End-to-end tests for the `antelope-playground` multi-frontend compiler, embedded `#![no_std]`
//! Rust Antelope SDK, `//@abi` synthesizer & `rs_abieos` codec, Spring `(0, 0)` MVP validation,
//! and live contract execution inside `antelope-wasm-wasmi` backed by `antelope-state`.

use std::collections::BTreeSet;
use std::str::FromStr;

use antelope_host::{
    CodeHashInfo, DbSecondaryKey, DbSecondaryKind, HostBackend, HostError, HostRuntime,
};
use antelope_playground::abi_gen::{
    abi_bin_to_json, abi_bin_to_json_def, abi_json_to_bin, compile_abi_json,
    synthesize_abi_from_source,
};
use antelope_playground::compiler::{compile_contract, probe_capabilities};
use antelope_playground::types::{CompileRequest, CompilerFrontend, DiagnosticLevel};
use antelope_primitives::{Checksum256, Name};
use antelope_state::{
    ActionDbContext, ActionIteratorCaches, ChainState, MemBackend, ReversibleLimits,
};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, TrapKind, WasmEngine};
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest as _, Sha256};

// ============================================================================
// Minimal Production-Backed `HostBackend` for Executing Compiled Contracts in Wasmi
// ============================================================================

struct TestHostBackend<'a> {
    state: &'a mut ChainState<MemBackend>,
    caches: ActionIteratorCaches,
    receiver: Name,
    action_data: Vec<u8>,
    auths: BTreeSet<Name>,
    console: String,
    return_value: Vec<u8>,
}

impl<'a> TestHostBackend<'a> {
    fn new(
        state: &'a mut ChainState<MemBackend>,
        receiver: Name,
        action_data: Vec<u8>,
        auths: &[Name],
    ) -> Self {
        Self {
            state,
            caches: ActionIteratorCaches::new(),
            receiver,
            action_data,
            auths: auths.iter().copied().collect(),
            console: String::new(),
            return_value: Vec::new(),
        }
    }

    fn with_db<T>(
        &mut self,
        f: impl FnOnce(&mut ActionDbContext<'_, MemBackend>) -> Result<T, antelope_state::StateError>,
    ) -> Result<T, HostError> {
        let mut db = ActionDbContext::new(self.state, &mut self.caches, self.receiver.as_u64());
        f(&mut db).map_err(|e| HostError::Database {
            reason: e.to_string(),
        })
    }
}

impl HostBackend for TestHostBackend<'_> {
    fn receiver(&self) -> Name {
        self.receiver
    }
    fn action_data(&self) -> &[u8] {
        &self.action_data
    }
    fn set_action_return_value(&mut self, data: &[u8]) -> Result<(), HostError> {
        self.return_value = data.to_vec();
        Ok(())
    }
    fn current_time_us(&self) -> u64 {
        1_750_000_000_000_000
    }
    fn publication_time_us(&self) -> u64 {
        1_750_000_000_000_000
    }
    fn block_num(&self) -> u32 {
        1
    }
    fn sender(&self) -> Name {
        Name::EMPTY
    }
    fn is_feature_activated(&self, _feature_digest: &Checksum256) -> bool {
        true
    }
    fn get_code_hash(&self, _account: Name) -> Result<CodeHashInfo, HostError> {
        Ok(CodeHashInfo::default())
    }
    fn contracts_console(&self) -> bool {
        true
    }
    fn console_append(&mut self, text: &str) {
        self.console.push_str(text);
    }
    fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
        if self.auths.contains(&account) {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }
    fn require_auth2(&mut self, account: Name, _permission: Name) -> Result<(), HostError> {
        self.require_auth(account)
    }
    fn has_auth(&self, account: Name) -> bool {
        self.auths.contains(&account)
    }
    fn require_recipient(&mut self, _account: Name) -> Result<(), HostError> {
        Ok(())
    }
    fn is_account(&self, _account: Name) -> bool {
        true
    }
    fn send_inline(&mut self, _serialized_action: &[u8]) -> Result<(), HostError> {
        Ok(())
    }
    fn send_context_free_inline(&mut self, _serialized_action: &[u8]) -> Result<(), HostError> {
        Ok(())
    }

    fn db_store_i64(
        &mut self,
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        data: &[u8],
    ) -> Result<i32, HostError> {
        self.with_db(|db| db.db_store_i64(scope.as_u64(), table.as_u64(), payer.as_u64(), id, data))
    }
    fn db_update_i64(&mut self, iterator: i32, payer: Name, data: &[u8]) -> Result<(), HostError> {
        self.with_db(|db| db.db_update_i64(iterator, payer.as_u64(), data))
    }
    fn db_remove_i64(&mut self, iterator: i32) -> Result<(), HostError> {
        self.with_db(|db| db.db_remove_i64(iterator))
    }
    fn db_get_i64(&self, iterator: i32) -> Result<Vec<u8>, HostError> {
        let (code, scope, table, pk) =
            self.caches
                .kv
                .get(iterator)
                .map_err(|e| HostError::Database {
                    reason: e.to_string(),
                })?;
        let rec = self
            .state
            .kv_get(code, scope, table, pk)
            .map_err(|e| HostError::Database {
                reason: e.to_string(),
            })?
            .ok_or_else(|| HostError::Database {
                reason: "kv row missing".into(),
            })?;
        Ok(rec.value)
    }
    fn db_next_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| db.db_next_i64(iterator))
    }
    fn db_previous_i64(&mut self, iterator: i32) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| db.db_previous_i64(iterator))
    }
    fn db_find_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        self.with_db(|db| db.db_find_i64(code.as_u64(), scope.as_u64(), table.as_u64(), id))
    }
    fn db_lowerbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        self.with_db(|db| db.db_lowerbound_i64(code.as_u64(), scope.as_u64(), table.as_u64(), id))
    }
    fn db_upperbound_i64(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        id: u64,
    ) -> Result<i32, HostError> {
        self.with_db(|db| db.db_upperbound_i64(code.as_u64(), scope.as_u64(), table.as_u64(), id))
    }
    fn db_end_i64(&mut self, code: Name, scope: Name, table: Name) -> Result<i32, HostError> {
        self.with_db(|db| db.db_end_i64(code.as_u64(), scope.as_u64(), table.as_u64()))
    }
    fn db_sec_store(
        &mut self,
        _scope: Name,
        _table: Name,
        _payer: Name,
        _id: u64,
        _secondary: DbSecondaryKey,
    ) -> Result<i32, HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_update(
        &mut self,
        _kind: DbSecondaryKind,
        _iterator: i32,
        _payer: Name,
        _secondary: DbSecondaryKey,
    ) -> Result<(), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_remove(&mut self, _kind: DbSecondaryKind, _iterator: i32) -> Result<(), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_find_primary(
        &mut self,
        _kind: DbSecondaryKind,
        _code: Name,
        _scope: Name,
        _table: Name,
        _primary: u64,
    ) -> Result<(i32, Option<DbSecondaryKey>), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_find_secondary(
        &mut self,
        _code: Name,
        _scope: Name,
        _table: Name,
        _secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<u64>), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_lowerbound(
        &mut self,
        _code: Name,
        _scope: Name,
        _table: Name,
        _secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_upperbound(
        &mut self,
        _code: Name,
        _scope: Name,
        _table: Name,
        _secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_end(
        &mut self,
        _kind: DbSecondaryKind,
        _code: Name,
        _scope: Name,
        _table: Name,
    ) -> Result<i32, HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_next(
        &mut self,
        _kind: DbSecondaryKind,
        _iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
    fn db_sec_previous(
        &mut self,
        _kind: DbSecondaryKind,
        _iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        Err(HostError::Database {
            reason: "secondary index unused in test".into(),
        })
    }
}

type PreparedWasmi = <WasmiEngine as WasmEngine>::Module;

fn prepare_wasmi_module(wasm_bytes: &[u8]) -> (WasmiEngine, PreparedWasmi) {
    let cfg = WasmConfig::SPRING_DEFAULT;
    let frontend = WasmFrontend::for_wasmi();
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let hash = Checksum256(Sha256::digest(wasm_bytes).into());
    let rewritten = frontend
        .validate_and_rewrite(hash, wasm_bytes, ValidationMode::Setcode, &cfg, &whitelist)
        .expect("compiled contract must pass strict Spring (0, 0) Setcode validate_and_rewrite");

    let engine = WasmiEngine::new(
        WasmiEngineConfig {
            max_stack_frames: cfg
                .max_call_depth
                .saturating_add(WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM),
            ..WasmiEngineConfig::default()
        },
        &cfg,
    )
    .expect("construct WasmiEngine");
    let module = engine.prepare(&rewritten).expect("prepare WasmiModule");
    (engine, module)
}

fn run_wasmi_action(
    engine: &WasmiEngine,
    module: &PreparedWasmi,
    state: &mut ChainState<MemBackend>,
    receiver: Name,
    action: Name,
    action_data: Vec<u8>,
    auths: &[Name],
) -> (ExecutionOutcome, String, Vec<u8>) {
    let backend = TestHostBackend::new(state, receiver, action_data, auths);
    let mut runtime = HostRuntime::new(backend);
    let inv = ApplyInvocation {
        receiver,
        code: receiver,
        action,
        max_pages: WasmConfig::SPRING_DEFAULT.max_pages,
        max_call_depth: WasmConfig::SPRING_DEFAULT.max_call_depth,
        deadline_us: 30_000_000,
    };
    let outcome = engine
        .execute(module, &inv, &mut runtime)
        .expect("wasmi engine invocation should not error internally");
    let backend = runtime.into_backend();
    (outcome, backend.console, backend.return_value)
}

fn read_table_row_bytes(
    state: &mut ChainState<MemBackend>,
    code: Name,
    scope: Name,
    table: Name,
    primary_key: u64,
) -> Option<Vec<u8>> {
    let mut caches = ActionIteratorCaches::new();
    let mut db = ActionDbContext::new(state, &mut caches, code.as_u64());
    let itr = db
        .db_find_i64(code.as_u64(), scope.as_u64(), table.as_u64(), primary_key)
        .ok()?;
    if itr < 0 {
        return None;
    }
    db.db_get_i64(itr).ok()
}

// ============================================================================
// Sample `#![no_std]` Rust Contracts Exercising the Embedded SDK & `//@abi`
// ============================================================================

const RUST_COUNTER_CONTRACT: &str = r#"
//@abi action inc(user:name, delta:uint64) -> uint64
//@abi action reset(user:name)
//@abi table counts i64 { owner:name, count:uint64 }

const ACT_INC: u64 = name("inc");
const ACT_RESET: u64 = name("reset");
const TBL_COUNTS: u64 = name("counts");

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if receiver != code {
        return;
    }
    let mut buf = [0u8; 64];
    let n = read_action_data(&mut buf);
    let mut reader = Reader::new(&buf[..n]);
    let table = TableI64::new(receiver, receiver, TBL_COUNTS);

    if action == ACT_INC {
        let user = reader.read_name().unwrap_or(0);
        let delta = reader.read_u64().unwrap_or(0);
        require_auth(user);
        check(delta > 0, "delta must be positive");

        let itr = table.find(user);
        let new_count = if itr >= 0 {
            let mut row_buf = [0u8; 16];
            let got = table.get(itr, &mut row_buf);
            let mut rr = Reader::new(&row_buf[..got]);
            let _owner = rr.read_name().unwrap_or(user);
            let prev = rr.read_u64().unwrap_or(0);
            let next = prev.checked_add(delta);
            check(next.is_some(), "counter overflow");
            let updated = next.unwrap_or(0);
            let mut out = [0u8; 16];
            let mut w = Writer::new(&mut out);
            w.write_name(user);
            w.write_u64(updated);
            table.update(itr, user, w.as_bytes());
            updated
        } else {
            let mut out = [0u8; 16];
            let mut w = Writer::new(&mut out);
            w.write_name(user);
            w.write_u64(delta);
            table.store(user, user, w.as_bytes());
            delta
        };

        print_str("count=");
        print_u64(new_count);
        set_action_return_value(&new_count.to_le_bytes());
    } else if action == ACT_RESET {
        let user = reader.read_name().unwrap_or(0);
        require_auth(user);
        let itr = table.find(user);
        check(itr >= 0, "counter not found");
        table.remove(itr);
        print_str("reset ok");
    } else {
        check(false, "unknown action");
    }
}
"#;

const RUST_VAULT_CONTRACT: &str = r#"#![no_std]
#![no_main]

use antelope_sdk::*;

//@abi action deposit(owner:name, amount:uint64)
//@abi action withdraw(owner:name, amount:uint64)
//@abi table vaults i64 { owner:name, balance:uint64 }

const ACT_DEPOSIT: u64 = name("deposit");
const ACT_WITHDRAW: u64 = name("withdraw");
const TBL_VAULTS: u64 = name("vaults");

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if receiver != code {
        return;
    }
    let mut raw = [0u8; 64];
    let n = read_action_data(&mut raw);
    // Deliberately exercise slice copying & sign extension to prove strict MVP lowering!
    let mut copy = [0u8; 64];
    copy[..n].copy_from_slice(&raw[..n]);
    let tag: i8 = if n > 0 { copy[0] as i8 } else { 0 };
    let _sign_extended: i64 = tag as i64;

    let mut r = Reader::new(&copy[..n]);
    let owner = r.read_name().unwrap_or(0);
    let amount = r.read_u64().unwrap_or(0);
    require_auth(owner);
    check(amount > 0, "amount must be positive");

    let vaults = TableI64::new(receiver, receiver, TBL_VAULTS);
    let itr = vaults.find(owner);

    if action == ACT_DEPOSIT {
        let new_bal = if itr >= 0 {
            let mut row = [0u8; 16];
            let got = vaults.get(itr, &mut row);
            let mut rr = Reader::new(&row[..got]);
            let _o = rr.read_name().unwrap_or(owner);
            let bal = rr.read_u64().unwrap_or(0);
            let sum = bal.checked_add(amount);
            check(sum.is_some(), "vault overflow");
            let v = sum.unwrap_or(0);
            let mut out = [0u8; 16];
            let mut w = Writer::new(&mut out);
            w.write_name(owner);
            w.write_u64(v);
            vaults.update(itr, owner, w.as_bytes());
            v
        } else {
            let mut out = [0u8; 16];
            let mut w = Writer::new(&mut out);
            w.write_name(owner);
            w.write_u64(amount);
            vaults.store(owner, owner, w.as_bytes());
            amount
        };
        print_str("deposited ");
        print_u64(new_bal);
    } else if action == ACT_WITHDRAW {
        check(itr >= 0, "vault missing");
        let mut row = [0u8; 16];
        let got = vaults.get(itr, &mut row);
        let mut rr = Reader::new(&row[..got]);
        let _o = rr.read_name().unwrap_or(owner);
        let bal = rr.read_u64().unwrap_or(0);
        check(bal >= amount, "insufficient balance");
        let remaining = bal - amount;
        if remaining == 0 {
            vaults.remove(itr);
        } else {
            let mut out = [0u8; 16];
            let mut w = Writer::new(&mut out);
            w.write_name(owner);
            w.write_u64(remaining);
            vaults.update(itr, owner, w.as_bytes());
        }
        print_str("withdrew ");
        print_u64(remaining);
    } else {
        check(false, "unknown vault action");
    }
}
"#;

// ============================================================================
// Tests
// ============================================================================

#[test]
fn probe_capabilities_detects_rustc_wasm32_and_builtin_frontends() {
    let caps = probe_capabilities();
    assert!(caps.wat_frontend_ready, "WAT frontend is always built-in");
    assert!(
        caps.raw_wasm_frontend_ready,
        "RawWasm validator is always built-in"
    );
    assert!(
        caps.rustc_available,
        "rustc should be detected on the host toolchain"
    );
    assert!(
        caps.rustc_version
            .as_deref()
            .is_some_and(|v| v.contains("rustc")),
        "rustc_version should report rustc version, got {:?}",
        caps.rustc_version
    );
    assert!(
        caps.wasm32_target_available,
        "wasm32-unknown-unknown target must be detected"
    );
    assert!(caps.rust_frontend_ready);
}

#[test]
fn rust_counter_contract_compiles_validates_mvp_synthesizes_abi_and_executes_in_wasmi() {
    let req = CompileRequest {
        name: "counter".to_owned(),
        frontend: CompilerFrontend::Rust,
        source: RUST_COUNTER_CONTRACT.to_owned(),
        abi_json: None,
    };

    let compiled = compile_contract(&req).expect("Rust counter contract must compile cleanly");
    assert_eq!(compiled.name, "counter");
    assert_eq!(compiled.frontend, CompilerFrontend::Rust);
    assert!(
        compiled.mvp_valid,
        "compiled Rust counter must pass Spring (0, 0) MVP validation; diagnostics={:?}",
        compiled.diagnostics
    );
    assert!(!compiled.wasm_bytes.is_empty());
    assert_eq!(
        compiled.code_hash_hex,
        hex::encode(Sha256::digest(&compiled.wasm_bytes))
    );
    assert!(!compiled.uses_floats);
    assert!(!compiled.uses_memory_grow);

    // Check extracted env.* imports
    for expected_import in [
        "read_action_data",
        "require_auth",
        "eosio_assert",
        "db_find_i64",
        "db_store_i64",
        "db_get_i64",
        "db_update_i64",
        "db_remove_i64",
        "prints_l",
        "printui",
        "set_action_return_value",
    ] {
        assert!(
            compiled.env_imports.iter().any(|s| s == expected_import),
            "expected env.{expected_import} in {:?}",
            compiled.env_imports
        );
    }

    // Check synthesized ABI JSON + binary ABI + rs_abieos round-trip
    let abi_json = compiled
        .abi_json
        .as_deref()
        .expect("ABI must be synthesized from //@abi annotations");
    assert!(abi_json.contains("eosio::abi/1.2"));
    assert!(
        !compiled.abi_binary.is_empty(),
        "abi_binary must be non-empty for setabi"
    );
    let roundtrip_abi_json =
        abi_bin_to_json_def(&compiled.abi_binary).expect("binary ABI must decode back to JSON");
    assert!(roundtrip_abi_json.contains("counts"));

    // Encode/decode action args via abi_json_to_bin & abi_bin_to_json (both raw bytes and hex)
    let inc_bin =
        abi_json_to_bin(abi_json, "inc", r#"{"user":"alice","delta":5}"#).expect("encode inc args");
    assert_eq!(inc_bin.len(), 16);
    let inc_decoded_bytes =
        abi_bin_to_json(abi_json, "inc", inc_bin.as_slice()).expect("decode inc from bytes");
    let inc_decoded_hex =
        abi_bin_to_json(abi_json, "inc", hex::encode(&inc_bin)).expect("decode inc from hex");
    assert_eq!(inc_decoded_bytes, inc_decoded_hex);
    let inc_val: serde_json::Value = serde_json::from_str(&inc_decoded_bytes).expect("valid json");
    assert_eq!(inc_val["user"], "alice");
    assert_eq!(inc_val["delta"], "5");

    // Execute the compiled Rust WASM contract in real `antelope-wasm-wasmi` + `antelope-state`!
    let (engine, module) = prepare_wasmi_module(&compiled.wasm_bytes);
    let mut state = ChainState::<MemBackend>::new_in_memory(ReversibleLimits::default());
    let contract_acct = Name::from_str("counter").unwrap();
    let alice = Name::from_str("alice").unwrap();
    let act_inc = Name::from_str("inc").unwrap();
    let act_reset = Name::from_str("reset").unwrap();
    let tbl_counts = Name::from_str("counts").unwrap();

    // 1. inc(alice, 5) with alice auth -> count = 5
    let (out1, console1, ret1) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        contract_acct,
        act_inc,
        inc_bin,
        &[alice],
    );
    assert_eq!(
        out1,
        ExecutionOutcome::Completed,
        "first inc should succeed, got {out1:?}"
    );
    assert_eq!(console1, "count=5");
    assert_eq!(ret1, 5u64.to_le_bytes());

    let row_bytes = read_table_row_bytes(
        &mut state,
        contract_acct,
        contract_acct,
        tbl_counts,
        alice.as_u64(),
    )
    .expect("counts row for alice must exist");
    let row_json = abi_bin_to_json(abi_json, "counts", row_bytes.as_slice())
        .expect("decode counts table row via synthesized ABI");
    let row_val: serde_json::Value = serde_json::from_str(&row_json).unwrap();
    assert_eq!(row_val["owner"], "alice");
    assert_eq!(row_val["count"], "5");

    // 2. inc(alice, 7) -> count = 12
    let inc7 = abi_json_to_bin(abi_json, "inc", r#"{"user":"alice","delta":7}"#).unwrap();
    let (out2, console2, ret2) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        contract_acct,
        act_inc,
        inc7,
        &[alice],
    );
    assert_eq!(out2, ExecutionOutcome::Completed);
    assert_eq!(console2, "count=12");
    assert_eq!(ret2, 12u64.to_le_bytes());

    // 3. Unauthorized call (missing alice auth) -> Trapped(HostAbort) mentioning authority
    let inc1 = abi_json_to_bin(abi_json, "inc", r#"{"user":"alice","delta":1}"#).unwrap();
    let (out_unauth, _, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        contract_acct,
        act_inc,
        inc1,
        &[],
    );
    assert!(
        matches!(
            out_unauth,
            ExecutionOutcome::Trapped(TrapKind::HostAbort { ref message })
                if message.contains("alice") && message.to_ascii_lowercase().contains("authority")
        ),
        "expected MissingAuthority trap for alice, got {out_unauth:?}"
    );

    // 4. Failed check(delta > 0, "delta must be positive") -> Trapped(HostAbort)
    let inc0 = abi_json_to_bin(abi_json, "inc", r#"{"user":"alice","delta":0}"#).unwrap();
    let (out_assert, _, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        contract_acct,
        act_inc,
        inc0,
        &[alice],
    );
    assert!(
        matches!(
            out_assert,
            ExecutionOutcome::Trapped(TrapKind::HostAbort { ref message })
                if message.contains("delta must be positive")
        ),
        "expected AssertionFailed('delta must be positive'), got {out_assert:?}"
    );

    // 5. reset(alice) -> removes row
    let reset_bin = abi_json_to_bin(abi_json, "reset", r#"{"user":"alice"}"#).unwrap();
    let (out_reset, console_reset, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        contract_acct,
        act_reset,
        reset_bin,
        &[alice],
    );
    assert_eq!(out_reset, ExecutionOutcome::Completed);
    assert_eq!(console_reset, "reset ok");
    assert!(
        read_table_row_bytes(
            &mut state,
            contract_acct,
            contract_acct,
            tbl_counts,
            alice.as_u64()
        )
        .is_none(),
        "reset must remove alice row"
    );
}

#[test]
fn rust_vault_contract_compiles_with_mvp_lowering_and_executes_in_wasmi() {
    let req = CompileRequest {
        name: "vault".to_owned(),
        frontend: CompilerFrontend::Rust,
        source: RUST_VAULT_CONTRACT.to_owned(),
        abi_json: None,
    };

    let compiled = compile_contract(&req).expect("Rust vault contract must compile cleanly");
    assert!(
        compiled.mvp_valid,
        "Rust vault contract must pass strict Spring (0, 0) MVP validation; diags={:?}",
        compiled.diagnostics
    );
    let abi_json = compiled.abi_json.as_deref().expect("synthesized vault ABI");
    assert!(!compiled.abi_binary.is_empty());

    let (engine, module) = prepare_wasmi_module(&compiled.wasm_bytes);
    let mut state = ChainState::<MemBackend>::new_in_memory(ReversibleLimits::default());
    let vault_acct = Name::from_str("vault").unwrap();
    let bob = Name::from_str("bob").unwrap();
    let act_deposit = Name::from_str("deposit").unwrap();
    let act_withdraw = Name::from_str("withdraw").unwrap();
    let tbl_vaults = Name::from_str("vaults").unwrap();

    // Deposit 100
    let dep100 = abi_json_to_bin(abi_json, "deposit", r#"{"owner":"bob","amount":100}"#).unwrap();
    let (out1, c1, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        vault_acct,
        act_deposit,
        dep100,
        &[bob],
    );
    assert_eq!(
        out1,
        ExecutionOutcome::Completed,
        "deposit failed: {out1:?}"
    );
    assert_eq!(c1, "deposited 100");

    // Withdraw 40 -> remaining 60
    let wd40 = abi_json_to_bin(abi_json, "withdraw", r#"{"owner":"bob","amount":40}"#).unwrap();
    let (out2, c2, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        vault_acct,
        act_withdraw,
        wd40,
        &[bob],
    );
    assert_eq!(
        out2,
        ExecutionOutcome::Completed,
        "withdraw failed: {out2:?}"
    );
    assert_eq!(c2, "withdrew 60");

    let row = read_table_row_bytes(&mut state, vault_acct, vault_acct, tbl_vaults, bob.as_u64())
        .expect("bob vault row must exist");
    let decoded = abi_bin_to_json(abi_json, "vaults", &row).unwrap();
    let val: serde_json::Value = serde_json::from_str(&decoded).unwrap();
    assert_eq!(val["owner"], "bob");
    assert_eq!(val["balance"], "60");

    // Over-withdraw 999 -> insufficient balance
    let wd999 = abi_json_to_bin(abi_json, "withdraw", r#"{"owner":"bob","amount":999}"#).unwrap();
    let (out3, _, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        vault_acct,
        act_withdraw,
        wd999,
        &[bob],
    );
    assert!(
        matches!(
            out3,
            ExecutionOutcome::Trapped(TrapKind::HostAbort { ref message })
                if message.contains("insufficient balance")
        ),
        "expected insufficient balance assertion, got {out3:?}"
    );
}

#[test]
fn rust_compile_error_reports_exact_user_line_column_and_hint() {
    // Line 1: comment
    // Line 2: blank
    // Line 3: #[no_mangle]
    // Line 4: pub extern "C" fn apply(...) {
    // Line 5:     let x: u64 = 1;
    // Line 6:     let y = unknown_symbol + x;  <-- error strictly on line 6!
    // Line 7:     print_u64(y);
    // Line 8: }
    let broken_rust = concat!(
        "// broken contract\n",
        "\n",
        "#[no_mangle]\n",
        "pub extern \"C\" fn apply(_receiver: u64, _code: u64, _action: u64) {\n",
        "    let x: u64 = 1;\n",
        "    let y = unknown_symbol + x;\n",
        "    print_u64(y);\n",
        "}\n",
    );

    let req = CompileRequest {
        name: "broken".to_owned(),
        frontend: CompilerFrontend::Rust,
        source: broken_rust.to_owned(),
        abi_json: None,
    };

    let err = compile_contract(&req).expect_err("broken Rust contract must fail compilation");
    assert_eq!(err.code, "RUSTC_COMPILE_ERROR");
    let primary = err
        .diagnostics
        .iter()
        .find(|d| d.level == DiagnosticLevel::Error)
        .expect("must contain at least one Error diagnostic");
    assert_eq!(
        primary.line,
        Some(6),
        "error line must map back to exact user source line 6, got {primary:?}"
    );
    assert!(
        primary.column.is_some_and(|c| c > 0),
        "column must be populated, got {primary:?}"
    );
    assert_eq!(primary.code, "E0425");
    assert!(
        primary.hint.as_deref().is_some_and(|h| !h.is_empty()),
        "diagnostic should carry an actionable hint, got {primary:?}"
    );
}

#[test]
fn wat_compilation_succeeds_fast_and_reports_syntax_errors() {
    let valid_wat = r#"
;; @abi action hi(user:name)
(module
  (import "env" "prints_l" (func $prints_l (param i32 i32)))
  (memory 1)
  (data (i32.const 16) "hello-wat")
  (func (export "apply") (param i64 i64 i64)
    (call $prints_l (i32.const 16) (i32.const 9))
  )
)
"#;

    let compiled = compile_contract(&CompileRequest {
        name: "hello_wat".to_owned(),
        frontend: CompilerFrontend::Wat,
        source: valid_wat.to_owned(),
        abi_json: None,
    })
    .expect("valid WAT must compile");

    assert!(compiled.mvp_valid, "diags={:?}", compiled.diagnostics);
    assert_eq!(compiled.env_imports, vec!["prints_l".to_owned()]);
    assert!(
        compiled
            .abi_json
            .as_deref()
            .is_some_and(|j| j.contains("\"hi\""))
    );
    assert!(!compiled.abi_binary.is_empty());

    // Verify it executes cleanly in Wasmi too
    let (engine, module) = prepare_wasmi_module(&compiled.wasm_bytes);
    let mut state = ChainState::<MemBackend>::new_in_memory(ReversibleLimits::default());
    let (out, console, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        Name::from_str("hello").unwrap(),
        Name::from_str("hi").unwrap(),
        Vec::new(),
        &[],
    );
    assert_eq!(out, ExecutionOutcome::Completed);
    assert_eq!(console, "hello-wat");

    // Syntax error in WAT
    let err = compile_contract(&CompileRequest {
        name: "bad_wat".to_owned(),
        frontend: CompilerFrontend::Wat,
        source: "(module (func (export \"apply\") (unclosed".to_owned(),
        abi_json: None,
    })
    .expect_err("malformed WAT must fail");
    assert_eq!(err.code, "WAT_SYNTAX_ERROR");
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.level == DiagnosticLevel::Error)
    );
}

#[test]
fn raw_wasm_validates_valid_base64_and_hex_and_rejects_post_mvp_with_hints() {
    let valid_wasm = wat::parse_str(
        r#"(module
            (import "env" "require_auth" (func $require_auth (param i64)))
            (func (export "apply") (param i64 i64 i64)
              (call $require_auth (local.get 0)))
        )"#,
    )
    .unwrap();

    // 1. Valid base64
    let b64_res = compile_contract(&CompileRequest {
        name: "raw_b64".to_owned(),
        frontend: CompilerFrontend::RawWasm,
        source: BASE64_STANDARD.encode(&valid_wasm),
        abi_json: None,
    })
    .expect("valid base64 raw wasm");
    assert!(b64_res.mvp_valid);
    assert_eq!(b64_res.env_imports, vec!["require_auth".to_owned()]);

    // 2. Valid 0x-prefixed hex
    let hex_res = compile_contract(&CompileRequest {
        name: "raw_hex".to_owned(),
        frontend: CompilerFrontend::RawWasm,
        source: format!("0x{}", hex::encode(&valid_wasm)),
        abi_json: None,
    })
    .expect("valid hex raw wasm");
    assert!(hex_res.mvp_valid);
    assert_eq!(hex_res.code_hash_hex, b64_res.code_hash_hex);

    // 3. Invalid post-MVP opcode: `i32.extend8_s` (0xC0)
    let sign_ext_wasm = wat::parse_str(
        r#"(module
            (func (export "apply") (param i64 i64 i64)
              (drop (i32.extend8_s (i32.const 42))))
        )"#,
    )
    .unwrap();
    let sign_ext_res = compile_contract(&CompileRequest {
        name: "post_mvp_sign_ext".to_owned(),
        frontend: CompilerFrontend::RawWasm,
        source: BASE64_STANDARD.encode(&sign_ext_wasm),
        abi_json: None,
    })
    .expect("RawWasm with post-MVP op returns CompiledContract with mvp_valid=false");
    assert!(!sign_ext_res.mvp_valid);
    assert!(
        sign_ext_res.diagnostics.iter().any(|d| {
            d.level == DiagnosticLevel::Error
                && d.code == "WASM_POST_MVP_OPCODE"
                && d.hint.as_deref().is_some_and(|h| h.contains("MVP"))
        }),
        "expected WASM_POST_MVP_OPCODE with hint, got {:?}",
        sign_ext_res.diagnostics
    );

    // 4. Invalid post-MVP bulk-memory `memory.fill` (0xFC 0x0B)
    let bulk_mem_wasm = wat::parse_str(
        r#"(module
            (memory 1)
            (func (export "apply") (param i64 i64 i64)
              (memory.fill (i32.const 0) (i32.const 0) (i32.const 16)))
        )"#,
    )
    .unwrap();
    let bulk_res = compile_contract(&CompileRequest {
        name: "post_mvp_bulk".to_owned(),
        frontend: CompilerFrontend::RawWasm,
        source: hex::encode(&bulk_mem_wasm),
        abi_json: None,
    })
    .expect("RawWasm bulk-memory returns mvp_valid=false");
    assert!(!bulk_res.mvp_valid);
    assert!(
        bulk_res.diagnostics.iter().any(|d| {
            d.level == DiagnosticLevel::Error
                && (d.code == "WASM_POST_MVP_OPCODE" || d.code == "WASM_POST_MVP_SECTION")
                && d.hint.is_some()
        }),
        "expected post-MVP diagnostic with hint, got {:?}",
        bulk_res.diagnostics
    );

    // 5. Missing `apply` export
    let no_apply_wasm = wat::parse_str(r#"(module (func (export "foo")))"#).unwrap();
    let no_apply = compile_contract(&CompileRequest {
        name: "no_apply".to_owned(),
        frontend: CompilerFrontend::RawWasm,
        source: BASE64_STANDARD.encode(&no_apply_wasm),
        abi_json: None,
    })
    .unwrap();
    assert!(!no_apply.mvp_valid);
    assert!(
        no_apply
            .diagnostics
            .iter()
            .any(|d| d.code == "WASM_MISSING_APPLY" && d.hint.is_some()),
        "got {:?}",
        no_apply.diagnostics
    );

    // 6. Forbidden WASI import
    let wasi_wasm = wat::parse_str(
        r#"(module
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (func (export "apply") (param i64 i64 i64)
              (call $exit (i32.const 0)))
        )"#,
    )
    .unwrap();
    let wasi_res = compile_contract(&CompileRequest {
        name: "wasi_forbidden".to_owned(),
        frontend: CompilerFrontend::RawWasm,
        source: BASE64_STANDARD.encode(&wasi_wasm),
        abi_json: None,
    })
    .unwrap();
    assert!(!wasi_res.mvp_valid);
    assert!(
        wasi_res
            .diagnostics
            .iter()
            .any(|d| d.code == "WASM_FORBIDDEN_IMPORT" && d.hint.is_some()),
        "got {:?}",
        wasi_res.diagnostics
    );

    // 7. Invalid encoding returns Err(CompileError)
    let decode_err = compile_contract(&CompileRequest {
        name: "garbage".to_owned(),
        frontend: CompilerFrontend::RawWasm,
        source: "!!!not-valid-base64-or-hex!!!".to_owned(),
        abi_json: None,
    })
    .expect_err("garbage raw wasm must fail decoding");
    assert_eq!(decode_err.code, "RAW_WASM_DECODE_ERROR");
}

#[test]
fn abi_gen_annotations_types_structs_and_validation_errors() {
    let annotated = r#"
//@abi type account_id = name
//@abi struct balance_row { owner:account_id, qty:uint64, note:string }
//@abi table balances i64 balance_row
//@abi action transfer(from:account_id, to:account_id, qty:uint64, memo:string) -> uint64
"#;
    let abi_json = synthesize_abi_from_source(annotated)
        .expect("synthesize")
        .expect("some abi");
    let compiled = compile_abi_json(&abi_json).expect("compile synthesized ABI via rs_abieos");
    assert!(!compiled.abi_binary.is_empty());

    let encoded = abi_json_to_bin(
        &compiled.abi_json,
        "transfer",
        r#"{"from":"alice","to":"bob","qty":42,"memo":"hello"}"#,
    )
    .expect("encode transfer");
    let decoded =
        abi_bin_to_json(&compiled.abi_json, "transfer", encoded.as_slice()).expect("decode");
    let v: serde_json::Value = serde_json::from_str(&decoded).unwrap();
    assert_eq!(v["from"], "alice");
    assert_eq!(v["to"], "bob");
    assert_eq!(v["qty"], "42");
    assert_eq!(v["memo"], "hello");

    // Invalid Antelope name on line 2 produces line-numbered diagnostic
    let bad_name_src = "// header\n//@abi action UPPERCASE_BAD(x:uint64)\n";
    let err = synthesize_abi_from_source(bad_name_src).expect_err("invalid name must fail");
    let diag = err.to_diagnostic();
    assert_eq!(diag.code, "ABI_INVALID_NAME");
    assert_eq!(diag.line, Some(2));
    assert!(diag.hint.is_some());

    // Invalid explicit ABI JSON fails cleanly
    let bad_abi = compile_abi_json(
        r#"{"version":"eosio::abi/1.2","structs":[{"name":"a","base":"","fields":[{"name":"x","type":"nonexistent_type_xyz"}]}],"actions":[{"name":"a","type":"a","ricardian_contract":""}],"tables":[]}"#,
    );
    assert!(
        bad_abi.is_err(),
        "unknown ABI field type must fail validation"
    );
}

#[test]
fn cpp_cdt_returns_clear_install_hint_when_unavailable() {
    let caps = probe_capabilities();
    if caps.cdt_cpp_available {
        // Host actually has native CDT installed — skip missing-CDT negative assertion.
        return;
    }

    let res = compile_contract(&CompileRequest {
        name: "hello_cpp".to_owned(),
        frontend: CompilerFrontend::CppCdt,
        source: "#include <eosio/eosio.hpp>\n".to_owned(),
        abi_json: None,
    });

    // If Docker isn't running with the CDT image locally, we must get a structured CDT_NOT_INSTALLED error.
    let err = res.expect_err("CppCdt without native CDT/local image must error cleanly");
    assert_eq!(err.code, "CDT_NOT_INSTALLED");
    assert!(err.diagnostics.iter().any(|d| {
        d.level == DiagnosticLevel::Error
            && d.hint
                .as_deref()
                .is_some_and(|h| h.contains("cdt") && h.contains("rust"))
    }));
}

#[test]
fn rust_sdk_panic_handler_names_table_iterators_and_codec_execute_in_wasmi() {
    let sdk_exercise_src = r#"
//@abi action names()
//@abi action iter()
//@abi action codec(flag:bool, v32:int32, label:string)
//@abi action dopanic()
//@abi action badcode()

const ACT_NAMES: u64 = name("names");
const ACT_ITER: u64 = name("iter");
const ACT_CODEC: u64 = name("codec");
const ACT_PANIC: u64 = name("dopanic");
const ACT_BADCODE: u64 = name("badcode");
const TBL_ITEMS: u64 = name("items");

#[no_mangle]
pub extern "C" fn apply(receiver: u64, code: u64, action: u64) {
    if receiver != code {
        return;
    }
    if action == ACT_NAMES {
        let mut out = [0u8; 32];
        let mut w = Writer::new(&mut out);
        w.write_name(Name::new("eosio.token").as_u64());
        w.write_name(name("abcdefghijklj"));
        w.write_name(current_receiver());
        w.write_u64(current_time());
        set_action_return_value(w.as_bytes());
    } else if action == ACT_ITER {
        let tbl = TableI64::new(receiver, receiver, TBL_ITEMS);
        tbl.store(receiver, 30, &30u64.to_le_bytes());
        tbl.store(receiver, 10, &10u64.to_le_bytes());
        tbl.store(receiver, 20, &20u64.to_le_bytes());

        let end = tbl.end();
        let itr10 = tbl.lower_bound(5);
        check(itr10 >= 0 && itr10 != end, "lower_bound(5) missing");
        let (itr20, pk20) = tbl.next(itr10);
        check(itr20 >= 0 && pk20 == 20, "next after 10 should be 20");
        let (itr30, pk30) = tbl.next(itr20);
        check(itr30 >= 0 && pk30 == 30, "next after 20 should be 30");
        let (itr_back, pk_back) = tbl.previous(itr30);
        check(itr_back >= 0 && pk_back == 20, "previous before 30 should be 20");

        let mut b = [0u8; 8];
        let n = tbl.get(itr20, &mut b);
        check(n == 8, "row size 8");
        set_action_return_value(&b);
    } else if action == ACT_CODEC {
        let sz = action_data_size();
        let mut buf = [0u8; 128];
        let n = read_action_data(&mut buf);
        check(n == sz, "read_action_data matches action_data_size");
        let mut r = Reader::new(&buf[..n]);
        let flag = r.read_bool().unwrap_or(false);
        let v32 = r.read_i32().unwrap_or(0);
        let label = r.read_str().unwrap_or("");
        check(flag, "flag must be true");
        check(v32 == -12345, "v32 mismatch");
        print_i64(v32 as i64);
        print_str(":");
        print_str(label);
        let mut out = [0u8; 64];
        let mut w = Writer::new(&mut out);
        w.write_str(label);
        set_action_return_value(w.as_bytes());
    } else if action == ACT_PANIC {
        panic!("boom from panic handler");
    } else if action == ACT_BADCODE {
        check_code(false, 9001);
    }
}
"#;

    let compiled = compile_contract(&CompileRequest {
        name: "sdk_full".to_owned(),
        frontend: CompilerFrontend::Rust,
        source: sdk_exercise_src.to_owned(),
        abi_json: None,
    })
    .expect("sdk_full must compile");
    assert!(compiled.mvp_valid, "diags={:?}", compiled.diagnostics);

    let abi_json = compiled.abi_json.as_deref().expect("synthesized abi");
    let (engine, module) = prepare_wasmi_module(&compiled.wasm_bytes);
    let mut state = ChainState::<MemBackend>::new_in_memory(ReversibleLimits::default());
    let acct = Name::from_str("sdkfull").unwrap();

    // 1. Compile-time Base32 `name()` bit-parity with `antelope_primitives::Name`
    let (out_n, _, ret_n) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        acct,
        Name::from_str("names").unwrap(),
        Vec::new(),
        &[acct],
    );
    assert_eq!(out_n, ExecutionOutcome::Completed);
    assert_eq!(ret_n.len(), 32);
    let got_token = u64::from_le_bytes(ret_n[0..8].try_into().unwrap());
    let got_13 = u64::from_le_bytes(ret_n[8..16].try_into().unwrap());
    let got_recv = u64::from_le_bytes(ret_n[16..24].try_into().unwrap());
    let got_time = u64::from_le_bytes(ret_n[24..32].try_into().unwrap());
    assert_eq!(got_token, Name::from_str("eosio.token").unwrap().as_u64());
    assert_eq!(got_13, Name::from_str("abcdefghijklj").unwrap().as_u64());
    assert_eq!(got_recv, acct.as_u64());
    assert_eq!(got_time, 1_750_000_000_000_000);

    // 2. TableI64 lower_bound / next / previous / end
    let (out_i, _, ret_i) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        acct,
        Name::from_str("iter").unwrap(),
        Vec::new(),
        &[acct],
    );
    assert_eq!(out_i, ExecutionOutcome::Completed);
    assert_eq!(ret_i, 20u64.to_le_bytes());

    // 3. Reader / Writer bool + i32 + varuint32 string round-trip with rs_abieos
    let codec_args = abi_json_to_bin(
        abi_json,
        "codec",
        r#"{"flag":true,"v32":-12345,"label":"antelope-mvp"}"#,
    )
    .expect("encode codec args");
    let (out_c, console_c, ret_c) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        acct,
        Name::from_str("codec").unwrap(),
        codec_args,
        &[acct],
    );
    assert_eq!(out_c, ExecutionOutcome::Completed);
    assert_eq!(console_c, "-12345:antelope-mvp");
    assert_eq!(ret_c[0], 12); // varuint32("antelope-mvp".len())
    assert_eq!(&ret_c[1..], b"antelope-mvp");

    // 4. `#[panic_handler]` forwards panic message to `env.eosio_assert(0, ...)`
    let (out_p, _, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        acct,
        Name::from_str("dopanic").unwrap(),
        Vec::new(),
        &[acct],
    );
    assert!(
        matches!(
            out_p,
            ExecutionOutcome::Trapped(TrapKind::HostAbort { ref message })
                if message.contains("boom from panic handler")
        ),
        "panic handler must forward message to eosio_assert, got {out_p:?}"
    );

    // 5. `check_code` forwards error code to `env.eosio_assert_code`
    let (out_bc, _, _) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        acct,
        Name::from_str("badcode").unwrap(),
        Vec::new(),
        &[acct],
    );
    assert!(
        matches!(
            out_bc,
            ExecutionOutcome::Trapped(TrapKind::HostAbort { ref message })
                if message.contains("9001")
        ),
        "check_code must trap with code 9001, got {out_bc:?}"
    );
}

#[test]
fn rust_mvp_lowering_overlapping_memcopy_memfill_and_sign_ext_execute_bit_accurately() {
    let lower_src = r#"
#[no_mangle]
pub extern "C" fn apply(_receiver: u64, _code: u64, _action: u64) {
    let mut data = [0u8; 32];
    // Trigger memory.fill
    data.fill(0x55);
    // Write known prefix "ABCDEFGH"
    let mut i = 0usize;
    while i < 8 {
        data[i] = b'A' + (i as u8);
        i += 1;
    }
    // Overlapping backward copy (dst > src): data[2..10] = data[0..8] -> "ABABCDEFGH"
    data.copy_within(0..8, 2);
    // Overlapping forward copy (dst < src): data[1..9] = data[2..10] -> "AABCDEFGHH"
    data.copy_within(2..10, 1);

    // Negative sign-extensions
    let s8: i8 = -5;
    let s16: i16 = -1234;
    let s32: i32 = -99999;
    let sum: i64 = (s8 as i64) + (s16 as i64) + (s32 as i64);

    let mut out = [0u8; 20];
    let mut w = Writer::new(&mut out);
    w.write_fixed(&data[0..12]);
    w.write_i64(sum);
    set_action_return_value(w.as_bytes());
}
"#;

    let compiled = compile_contract(&CompileRequest {
        name: "mvp_lower_test".to_owned(),
        frontend: CompilerFrontend::Rust,
        source: lower_src.to_owned(),
        abi_json: None,
    })
    .expect("mvp_lower_test must compile");
    assert!(
        compiled.mvp_valid,
        "lowered Rust binary must pass strict Spring (0, 0) MVP; diags={:?}",
        compiled.diagnostics
    );

    let (engine, module) = prepare_wasmi_module(&compiled.wasm_bytes);
    let mut state = ChainState::<MemBackend>::new_in_memory(ReversibleLimits::default());
    let acct = Name::from_str("lowertest").unwrap();
    let (out, _, ret) = run_wasmi_action(
        &engine,
        &module,
        &mut state,
        acct,
        Name::from_str("run").unwrap(),
        Vec::new(),
        &[acct],
    );
    assert_eq!(out, ExecutionOutcome::Completed);
    assert_eq!(ret.len(), 20);
    // Expected: [A, A, B, C, D, E, F, G, H, H, 0x55, 0x55]
    assert_eq!(&ret[0..10], b"AABCDEFGHH");
    assert_eq!(&ret[10..12], &[0x55, 0x55]);
    let sum = i64::from_le_bytes(ret[12..20].try_into().unwrap());
    assert_eq!(sum, -5i64 - 1234i64 - 99999i64);
}

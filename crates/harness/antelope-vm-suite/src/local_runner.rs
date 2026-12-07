//! Local triple-tier lockstep verification (`Wasmi == Wasmtime(Winch) == Wasmtime(Cranelift)`)
//! against our real `antelope-state` multi-index `ChainState<MemBackend>` + `ActionDbContext`.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use antelope_host::{
    CodeHashInfo, DbSecondaryKey, DbSecondaryKind, HostBackend, HostError, HostRuntime,
};
use antelope_primitives::{Action, Checksum256, FcDecode, FcEncode, Name, PermissionLevel};
use antelope_state::{
    ActionDbContext, ActionIteratorCaches, ChainState, Key256, MemBackend, ReversibleLimits,
};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, WasmEngine};
use antelope_wasm_frontend::{
    SoftFloatPlacement, ValidationMode, WasmConfig, WasmFrontend,
    signatures::{FEAT_ALL, whitelisted_intrinsics_for_mask},
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{LockstepEngine, WasmtimeEngine, WasmtimeEngineConfig};
use anyhow::{Context, Result, bail};
use sha2::{Digest as _, Sha256};

use crate::invalid_wasm::build_invalid_wasm_corpus;
use crate::peer::build_peer_wasm;
use crate::primary::build_primary_wasm;

/// Summary of one local lockstep test case.
#[derive(Debug, Clone)]
pub struct LocalCaseResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

fn sha256_checksum(bytes: &[u8]) -> Checksum256 {
    let arr: [u8; 32] = Sha256::digest(bytes).into();
    Checksum256(arr)
}

fn state_err(e: antelope_state::StateError) -> HostError {
    HostError::Database {
        reason: e.to_string(),
    }
}

fn f128_words_to_bytes(w: [u64; 2]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&w[0].to_le_bytes());
    out[8..].copy_from_slice(&w[1].to_le_bytes());
    out
}

fn f128_bytes_to_words(b: [u8; 16]) -> [u64; 2] {
    [
        u64::from_le_bytes(b[..8].try_into().expect("8")),
        u64::from_le_bytes(b[8..].try_into().expect("8")),
    ]
}

/// Local `HostBackend` backed by our real production `antelope-state::ChainState<MemBackend>`
/// and `ActionDbContext` so every primary and secondary index intrinsic executes through real
/// `antelope-state` B-tree ordering and RAM-delta logic.
struct SuiteHostBackend<'a> {
    state: &'a mut ChainState<MemBackend>,
    caches: ActionIteratorCaches,
    receiver: Name,
    sender: Name,
    action_data: Vec<u8>,
    return_value: Vec<u8>,
    context_free: bool,
    accounts: BTreeSet<Name>,
    auths: BTreeSet<(Name, Option<Name>)>,
    recipients: Vec<Name>,
    inline_actions: Vec<Vec<u8>>,
    activated_features: BTreeSet<Checksum256>,
    code_hashes: BTreeMap<Name, CodeHashInfo>,
    active_producers: Vec<Name>,
    packed_trx: Vec<u8>,
    packed_act: Vec<u8>,
    context_free_data: Vec<Vec<u8>>,
    console: String,
}

struct SuiteBackendConfig {
    receiver: Name,
    sender: Name,
    action_data: Vec<u8>,
    context_free: bool,
    auths: BTreeSet<(Name, Option<Name>)>,
    accounts: BTreeSet<Name>,
    code_hashes: BTreeMap<Name, CodeHashInfo>,
    context_free_data: Vec<Vec<u8>>,
}

impl<'a> SuiteHostBackend<'a> {
    fn new(state: &'a mut ChainState<MemBackend>, cfg: SuiteBackendConfig) -> Self {
        let SuiteBackendConfig {
            receiver,
            sender,
            action_data,
            context_free,
            auths,
            accounts,
            code_hashes,
            context_free_data,
        } = cfg;
        let mut activated_features = BTreeSet::new();
        // Activate ACTION_RETURN_VALUE & BLS_PRIMITIVES2 matching Alcor Testnet
        for (desc, id) in [
            (
                "69b064c5178e2738e144ed6caa9349a3995370d78db29e494b3126ebd9111966",
                13u32,
            ),
            (
                "c0cce5bcd8ea19a28d9e12eafda65ebe6d0e0177e280d4f20c7ad66dcd9e011b",
                21u32,
            ),
        ] {
            let mut h = antelope_primitives::FcSha256Writer::new();
            h.write_u32(0);
            h.write_raw(&hex::decode(desc).expect("hex"));
            h.write_varuint32(0);
            h.write_u32(id);
            activated_features.insert(h.finalize());
        }
        let dummy_act = Action {
            account: receiver,
            name: Name::from_str("sysinfo").expect("name"),
            authorization: vec![PermissionLevel {
                actor: receiver,
                permission: Name::from_str("active").expect("name"),
            }],
            data: action_data.clone(),
        };
        let packed_act = dummy_act.to_fc_bytes().unwrap_or_default();
        let packed_trx = packed_act.clone();

        Self {
            state,
            caches: ActionIteratorCaches::new(),
            receiver,
            sender,
            action_data,
            return_value: Vec::new(),
            context_free,
            accounts,
            auths,
            recipients: Vec::new(),
            inline_actions: Vec::new(),
            activated_features,
            code_hashes,
            active_producers: vec![
                Name::from_str("eosrio").expect("name"),
                Name::from_str("eosusa").expect("name"),
            ],
            packed_trx,
            packed_act,
            context_free_data,
            console: String::new(),
        }
    }

    fn with_db<T>(
        &mut self,
        f: impl FnOnce(&mut ActionDbContext<'_, MemBackend>) -> Result<T, antelope_state::StateError>,
    ) -> Result<T, HostError> {
        let mut db = ActionDbContext::new(self.state, &mut self.caches, self.receiver.as_u64());
        let out = f(&mut db).map_err(state_err)?;
        let deltas = db.into_ram_deltas();
        for delta in deltas.as_slice() {
            let payer = Name::from_raw(delta.account);
            if delta.delta > 0 && payer != self.receiver && !self.has_auth(payer) {
                return Err(HostError::MissingAuthority { account: payer });
            }
        }
        Ok(out)
    }
}

impl HostBackend for SuiteHostBackend<'_> {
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
        1_796_600_000_000_000
    }
    fn publication_time_us(&self) -> u64 {
        1_796_600_000_000_000
    }
    fn block_num(&self) -> u32 {
        5_405_000
    }
    fn sender(&self) -> Name {
        self.sender
    }
    fn is_feature_activated(&self, feature_digest: &Checksum256) -> bool {
        self.activated_features.contains(feature_digest)
    }
    fn get_code_hash(&self, account: Name) -> Result<CodeHashInfo, HostError> {
        Ok(self.code_hashes.get(&account).copied().unwrap_or_default())
    }
    fn is_context_free(&self) -> bool {
        self.context_free
    }
    fn contracts_console(&self) -> bool {
        true
    }
    fn console_append(&mut self, text: &str) {
        self.console.push_str(text);
    }

    fn require_auth(&mut self, account: Name) -> Result<(), HostError> {
        if self.has_auth(account) {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }
    fn require_auth2(&mut self, account: Name, permission: Name) -> Result<(), HostError> {
        if self.auths.contains(&(account, Some(permission)))
            || self.auths.contains(&(account, None))
        {
            Ok(())
        } else {
            Err(HostError::MissingAuthority { account })
        }
    }
    fn has_auth(&self, account: Name) -> bool {
        self.auths.iter().any(|(a, _)| *a == account)
    }
    fn require_recipient(&mut self, account: Name) -> Result<(), HostError> {
        if !self.recipients.contains(&account) {
            self.recipients.push(account);
        }
        Ok(())
    }
    fn is_account(&self, account: Name) -> bool {
        self.accounts.contains(&account)
    }
    fn get_account_creation_time(&self, _account: Name) -> Result<i64, HostError> {
        Ok(1_796_500_000_000_000)
    }

    fn send_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        self.inline_actions.push(serialized_action.to_vec());
        Ok(())
    }
    fn send_context_free_inline(&mut self, serialized_action: &[u8]) -> Result<(), HostError> {
        self.inline_actions.push(serialized_action.to_vec());
        Ok(())
    }
    fn packed_transaction_bytes(&self) -> Result<Vec<u8>, HostError> {
        Ok(self.packed_trx.clone())
    }
    fn transaction_expiration_sec(&self) -> Result<u32, HostError> {
        Ok(1_796_600_120)
    }
    fn tapos_block_num(&self) -> Result<u32, HostError> {
        Ok(4_999)
    }
    fn tapos_block_prefix(&self) -> Result<u32, HostError> {
        Ok(0x1234_5678)
    }
    fn get_action_bytes(&self, action_type: u32, index: u32) -> Result<Option<Vec<u8>>, HostError> {
        if action_type == 1 && index == 0 {
            Ok(Some(self.packed_act.clone()))
        } else {
            Ok(None)
        }
    }
    fn get_context_free_data(&self, index: u32) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self.context_free_data.get(index as usize).cloned())
    }
    fn get_active_producers(&self) -> Result<Vec<Name>, HostError> {
        Ok(self.active_producers.clone())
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
        let (code, scope, table, pk) = self.caches.kv.get(iterator).map_err(state_err)?;
        let rec = self
            .state
            .kv_get(code, scope, table, pk)
            .map_err(state_err)?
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
        scope: Name,
        table: Name,
        payer: Name,
        id: u64,
        secondary: DbSecondaryKey,
    ) -> Result<i32, HostError> {
        self.with_db(|db| match secondary {
            DbSecondaryKey::Idx64(v) => {
                db.db_idx64_store(scope.as_u64(), table.as_u64(), payer.as_u64(), id, v)
            }
            DbSecondaryKey::Idx128(v) => {
                db.db_idx128_store(scope.as_u64(), table.as_u64(), payer.as_u64(), id, v)
            }
            DbSecondaryKey::Idx256(v) => db.db_idx256_store(
                scope.as_u64(),
                table.as_u64(),
                payer.as_u64(),
                id,
                Key256(v),
            ),
            DbSecondaryKey::IdxDouble(bits) => {
                db.db_idx_double_store(scope.as_u64(), table.as_u64(), payer.as_u64(), id, bits)
            }
            DbSecondaryKey::IdxLongDouble(words) => db.db_idx_long_double_store(
                scope.as_u64(),
                table.as_u64(),
                payer.as_u64(),
                id,
                f128_words_to_bytes(words),
            ),
        })
    }
    fn db_sec_update(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
        payer: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(), HostError> {
        if kind != secondary.kind() {
            return Err(HostError::Database {
                reason: "secondary kind mismatch".into(),
            });
        }
        self.with_db(|db| match secondary {
            DbSecondaryKey::Idx64(v) => db.db_idx64_update(iterator, payer.as_u64(), v),
            DbSecondaryKey::Idx128(v) => db.db_idx128_update(iterator, payer.as_u64(), v),
            DbSecondaryKey::Idx256(v) => db.db_idx256_update(iterator, payer.as_u64(), Key256(v)),
            DbSecondaryKey::IdxDouble(bits) => {
                db.db_idx_double_update(iterator, payer.as_u64(), bits)
            }
            DbSecondaryKey::IdxLongDouble(words) => {
                db.db_idx_long_double_update(iterator, payer.as_u64(), f128_words_to_bytes(words))
            }
        })
    }
    fn db_sec_remove(&mut self, kind: DbSecondaryKind, iterator: i32) -> Result<(), HostError> {
        self.with_db(|db| match kind {
            DbSecondaryKind::Idx64 => db.db_idx64_remove(iterator),
            DbSecondaryKind::Idx128 => db.db_idx128_remove(iterator),
            DbSecondaryKind::Idx256 => db.db_idx256_remove(iterator),
            DbSecondaryKind::IdxDouble => db.db_idx_double_remove(iterator),
            DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_remove(iterator),
        })
    }
    fn db_sec_find_primary(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
        primary: u64,
    ) -> Result<(i32, Option<DbSecondaryKey>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match kind {
                DbSecondaryKind::Idx64 => {
                    let (i, v) = db.db_idx64_find_primary(c, s, t, primary)?;
                    Ok((i, v.map(DbSecondaryKey::Idx64)))
                }
                DbSecondaryKind::Idx128 => {
                    let (i, v) = db.db_idx128_find_primary(c, s, t, primary)?;
                    Ok((i, v.map(DbSecondaryKey::Idx128)))
                }
                DbSecondaryKind::Idx256 => {
                    let (i, v) = db.db_idx256_find_primary(c, s, t, primary)?;
                    Ok((i, v.map(|k| DbSecondaryKey::Idx256(k.0))))
                }
                DbSecondaryKind::IdxDouble => {
                    let (i, v) = db.db_idx_double_find_primary(c, s, t, primary)?;
                    Ok((i, v.map(DbSecondaryKey::IdxDouble)))
                }
                DbSecondaryKind::IdxLongDouble => {
                    let (i, v) = db.db_idx_long_double_find_primary(c, s, t, primary)?;
                    Ok((
                        i,
                        v.map(|b| DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(b))),
                    ))
                }
            }
        })
    }
    fn db_sec_find_secondary(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match secondary {
                DbSecondaryKey::Idx64(v) => db.db_idx64_find_secondary(c, s, t, v),
                DbSecondaryKey::Idx128(v) => db.db_idx128_find_secondary(c, s, t, v),
                DbSecondaryKey::Idx256(v) => db.db_idx256_find_secondary(c, s, t, Key256(v)),
                DbSecondaryKey::IdxDouble(bits) => db.db_idx_double_find_secondary(c, s, t, bits),
                DbSecondaryKey::IdxLongDouble(words) => {
                    db.db_idx_long_double_find_secondary(c, s, t, f128_words_to_bytes(words))
                }
            }
        })
    }
    fn db_sec_lowerbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match secondary {
                DbSecondaryKey::Idx64(v) => {
                    let (i, r) = db.db_idx64_lowerbound(c, s, t, v)?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::Idx64(k)))))
                }
                DbSecondaryKey::Idx128(v) => {
                    let (i, r) = db.db_idx128_lowerbound(c, s, t, v)?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::Idx128(k)))))
                }
                DbSecondaryKey::Idx256(v) => {
                    let (i, r) = db.db_idx256_lowerbound(c, s, t, Key256(v))?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::Idx256(k.0)))))
                }
                DbSecondaryKey::IdxDouble(bits) => {
                    let (i, r) = db.db_idx_double_lowerbound(c, s, t, bits)?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::IdxDouble(k)))))
                }
                DbSecondaryKey::IdxLongDouble(words) => {
                    let (i, r) =
                        db.db_idx_long_double_lowerbound(c, s, t, f128_words_to_bytes(words))?;
                    Ok((
                        i,
                        r.map(|(pk, k)| {
                            (pk, DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(k)))
                        }),
                    ))
                }
            }
        })
    }
    fn db_sec_upperbound(
        &mut self,
        code: Name,
        scope: Name,
        table: Name,
        secondary: DbSecondaryKey,
    ) -> Result<(i32, Option<(u64, DbSecondaryKey)>), HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match secondary {
                DbSecondaryKey::Idx64(v) => {
                    let (i, r) = db.db_idx64_upperbound(c, s, t, v)?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::Idx64(k)))))
                }
                DbSecondaryKey::Idx128(v) => {
                    let (i, r) = db.db_idx128_upperbound(c, s, t, v)?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::Idx128(k)))))
                }
                DbSecondaryKey::Idx256(v) => {
                    let (i, r) = db.db_idx256_upperbound(c, s, t, Key256(v))?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::Idx256(k.0)))))
                }
                DbSecondaryKey::IdxDouble(bits) => {
                    let (i, r) = db.db_idx_double_upperbound(c, s, t, bits)?;
                    Ok((i, r.map(|(pk, k)| (pk, DbSecondaryKey::IdxDouble(k)))))
                }
                DbSecondaryKey::IdxLongDouble(words) => {
                    let (i, r) =
                        db.db_idx_long_double_upperbound(c, s, t, f128_words_to_bytes(words))?;
                    Ok((
                        i,
                        r.map(|(pk, k)| {
                            (pk, DbSecondaryKey::IdxLongDouble(f128_bytes_to_words(k)))
                        }),
                    ))
                }
            }
        })
    }
    fn db_sec_end(
        &mut self,
        kind: DbSecondaryKind,
        code: Name,
        scope: Name,
        table: Name,
    ) -> Result<i32, HostError> {
        self.with_db(|db| {
            let (c, s, t) = (code.as_u64(), scope.as_u64(), table.as_u64());
            match kind {
                DbSecondaryKind::Idx64 => db.db_idx64_end(c, s, t),
                DbSecondaryKind::Idx128 => db.db_idx128_end(c, s, t),
                DbSecondaryKind::Idx256 => db.db_idx256_end(c, s, t),
                DbSecondaryKind::IdxDouble => db.db_idx_double_end(c, s, t),
                DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_end(c, s, t),
            }
        })
    }
    fn db_sec_next(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| match kind {
            DbSecondaryKind::Idx64 => db.db_idx64_next(iterator),
            DbSecondaryKind::Idx128 => db.db_idx128_next(iterator),
            DbSecondaryKind::Idx256 => db.db_idx256_next(iterator),
            DbSecondaryKind::IdxDouble => db.db_idx_double_next(iterator),
            DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_next(iterator),
        })
    }
    fn db_sec_previous(
        &mut self,
        kind: DbSecondaryKind,
        iterator: i32,
    ) -> Result<(i32, Option<u64>), HostError> {
        self.with_db(|db| match kind {
            DbSecondaryKind::Idx64 => db.db_idx64_previous(iterator),
            DbSecondaryKind::Idx128 => db.db_idx128_previous(iterator),
            DbSecondaryKind::Idx256 => db.db_idx256_previous(iterator),
            DbSecondaryKind::IdxDouble => db.db_idx_double_previous(iterator),
            DbSecondaryKind::IdxLongDouble => db.db_idx_long_double_previous(iterator),
        })
    }
}

/// Runs the entire VM test suite locally under triple-tier lockstep
/// (`Wasmi == Wasmtime(Winch) == Wasmtime(Cranelift)`), covering:
/// - Strict Antelope frontend validation & SoftFloat rewriting of `vmtest_primary` & `vmtest_peer`
/// - All 6 negative invalid-WASM validation rejections
/// - All positive actions (`wcore`, `float`, `dbprim`, `dbidx`, `crypto1`, `crypto2`, `bls`,
///   `sysinfo`, `exitok`, `xcall` + peer notification + `ping` + `pong` round-trip, `cfa`)
/// - All 14 negative runtime traps (`traps` modes `0..=13`)
pub fn run_local_lockstep_suite() -> Result<Vec<LocalCaseResult>> {
    // Spawn on a 16 MiB stack thread so Windows' 1 MiB default main-thread stack never
    // overflows during unoptimized debug builds or deep 1024-frame call-depth trap tests.
    std::thread::Builder::new()
        .name("antelope-vm-suite-local".to_owned())
        .stack_size(16 * 1024 * 1024)
        .spawn(run_local_lockstep_suite_inner)
        .context("spawning local lockstep worker thread")?
        .join()
        .map_err(|_| anyhow::anyhow!("local lockstep worker thread panicked"))?
}

fn run_local_lockstep_suite_inner() -> Result<Vec<LocalCaseResult>> {
    let mut results = Vec::new();
    let cfg = WasmConfig::SPRING_DEFAULT;
    let frontend = WasmFrontend::new(SoftFloatPlacement::HostCalls);
    let whitelist = whitelisted_intrinsics_for_mask(FEAT_ALL);

    // 1. Validate & rewrite primary & peer WASMs
    let prim_wasm = build_primary_wasm();
    let peer_wasm = build_peer_wasm();
    let prim_hash = sha256_checksum(&prim_wasm);
    let peer_hash = sha256_checksum(&peer_wasm);

    let prim_rewritten = frontend
        .validate_and_rewrite(
            prim_hash,
            &prim_wasm,
            ValidationMode::Setcode,
            &cfg,
            &whitelist,
        )
        .context("vmtest_primary failed Setcode Antelope frontend validation")?;
    let peer_rewritten = frontend
        .validate_and_rewrite(
            peer_hash,
            &peer_wasm,
            ValidationMode::Setcode,
            &cfg,
            &whitelist,
        )
        .context("vmtest_peer failed Setcode Antelope frontend validation")?;

    results.push(LocalCaseResult {
        name: "validate:vmtest_primary".into(),
        passed: true,
        detail: format!("{} bytes MVP WASM -> strict OK", prim_wasm.len()),
    });
    results.push(LocalCaseResult {
        name: "validate:vmtest_peer".into(),
        passed: true,
        detail: format!("{} bytes MVP WASM -> strict OK", peer_wasm.len()),
    });

    // 2. Negative WASM validation corpus (all 6 MUST be rejected)
    for bad in build_invalid_wasm_corpus() {
        let h = sha256_checksum(&bad.wasm);
        match frontend.validate_and_rewrite(h, &bad.wasm, ValidationMode::Setcode, &cfg, &whitelist)
        {
            Ok(_) => bail!(
                "invalid WASM '{}' unexpectedly passed validation!",
                bad.name
            ),
            Err(e) => results.push(LocalCaseResult {
                name: format!("invalid_wasm:{}", bad.name),
                passed: true,
                detail: format!("rejected as expected: {e}"),
            }),
        }
    }

    // 3. Build triple-tier lockstep engine: Wasmi == Winch == Cranelift!
    let wasmi = WasmiEngine::new(
        WasmiEngineConfig {
            max_stack_frames: cfg
                .max_call_depth
                .saturating_add(WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM),
            ..WasmiEngineConfig::default()
        },
        &cfg,
    )?;
    let winch = WasmtimeEngine::new(WasmtimeEngineConfig::winch_for(&cfg), &cfg)?;
    let cranelift = WasmtimeEngine::new(WasmtimeEngineConfig::cranelift_for(&cfg), &cfg)?;
    let engine = LockstepEngine::with_cranelift(wasmi, winch, cranelift);

    let prim_mod = engine.prepare(&prim_rewritten)?;
    let peer_mod = engine.prepare(&peer_rewritten)?;

    let acct1 = Name::from_str("antrusttest1").expect("name");
    let acct2 = Name::from_str("antrusttest2").expect("name");
    let eosio = Name::from_str("eosio").expect("name");
    let eosio_token = Name::from_str("eosio.token").expect("name");
    let active = Name::from_str("active").expect("name");

    let mut accounts = BTreeSet::new();
    accounts.extend([acct1, acct2, eosio, eosio_token]);

    let mut code_hashes = BTreeMap::new();
    code_hashes.insert(
        acct1,
        CodeHashInfo {
            code_sequence: 1,
            code_hash: prim_hash,
            vm_type: 0,
            vm_version: 0,
        },
    );
    code_hashes.insert(
        acct2,
        CodeHashInfo {
            code_sequence: 1,
            code_hash: peer_hash,
            vm_type: 0,
            vm_version: 0,
        },
    );
    code_hashes.insert(
        eosio_token,
        CodeHashInfo {
            code_sequence: 1,
            code_hash: sha256_checksum(b"eosio.token-placeholder"),
            vm_type: 0,
            vm_version: 0,
        },
    );

    let mut state = ChainState::<MemBackend>::new_in_memory(ReversibleLimits::default());

    type InvokeOutput = (ExecutionOutcome, Vec<u8>, Vec<Name>, Vec<Vec<u8>>);

    let invoke_one = |state: &mut ChainState<MemBackend>,
                      module: &_,
                      receiver: Name,
                      code: Name,
                      action_name: &str,
                      sender: Name,
                      action_data: Vec<u8>,
                      context_free: bool,
                      auth_accts: &[Name],
                      cfd: Vec<Vec<u8>>|
     -> Result<InvokeOutput> {
        let mut auths = BTreeSet::new();
        for &a in auth_accts {
            auths.insert((a, Some(active)));
        }
        let backend = SuiteHostBackend::new(
            state,
            SuiteBackendConfig {
                receiver,
                sender,
                action_data,
                context_free,
                auths,
                accounts: accounts.clone(),
                code_hashes: code_hashes.clone(),
                context_free_data: cfd,
            },
        );
        let mut ctx = HostRuntime::new(backend);
        let inv = ApplyInvocation {
            receiver,
            code,
            action: Name::from_str(action_name).expect("action name"),
            max_pages: cfg.max_pages,
            max_call_depth: cfg.max_call_depth,
            deadline_us: 30_000_000,
        };
        let outcome = engine
            .execute(module, &inv, &mut ctx)
            .with_context(|| format!("lockstep execution failed on {receiver}::{action_name}"))?;
        let backend = ctx.into_backend();
        Ok((
            outcome,
            backend.return_value,
            backend.recipients,
            backend.inline_actions,
        ))
    };

    // 4. Positive single-contract actions (all must succeed identically across Wasmi == Winch == Cranelift!)
    for act in [
        "wcore", "float", "dbprim", "dbidx", "crypto1", "crypto2", "bls", "sysinfo", "exitok",
    ] {
        let (outcome, ret, _, _) = invoke_one(
            &mut state,
            &prim_mod,
            acct1,
            acct1,
            act,
            Name::EMPTY,
            Vec::new(),
            false,
            &[acct1],
            Vec::new(),
        )?;
        match outcome {
            ExecutionOutcome::Completed | ExecutionOutcome::Exited { code: 0 } => {
                if ret.len() != 32 {
                    bail!(
                        "{act} expected 32-byte return hash, got {} bytes",
                        ret.len()
                    );
                }
                results.push(LocalCaseResult {
                    name: format!("lockstep:{act}"),
                    passed: true,
                    detail: format!("wasmi==winch==cranelift ret={}", hex::encode(&ret[..8])),
                });
            }
            other => bail!("{act} did not succeed: {other:?}"),
        }
    }

    // 5. Cross-contract round-trip: xcall -> notify peer -> inline peer::ping -> inline acct1::pong
    let nonce: u64 = 0x1122_3344_5566_7788;
    let mut xcall_args = Vec::with_capacity(16);
    xcall_args.extend_from_slice(&acct2.as_u64().to_le_bytes());
    xcall_args.extend_from_slice(&nonce.to_le_bytes());
    let (out_x, ret_x, recips, inlines) = invoke_one(
        &mut state,
        &prim_mod,
        acct1,
        acct1,
        "xcall",
        Name::EMPTY,
        xcall_args.clone(),
        false,
        &[acct1],
        Vec::new(),
    )?;
    assert_eq!(out_x, ExecutionOutcome::Completed);
    assert_eq!(ret_x.len(), 32);
    assert_eq!(recips, vec![acct2]);
    assert_eq!(inlines.len(), 1);

    // Notification on peer (receiver=acct2, code=acct1, action=xcall, sender=acct1 per Spring apply_context.cpp:1080)
    let (out_n, _, _, _) = invoke_one(
        &mut state,
        &peer_mod,
        acct2,
        acct1,
        "xcall",
        acct1,
        xcall_args,
        false,
        &[acct1],
        Vec::new(),
    )?;
    assert_eq!(out_n, ExecutionOutcome::Completed);

    // Inline peer::ping
    let ping_act = Action::from_fc_bytes(&inlines[0]).context("decode inline ping")?;
    assert_eq!(ping_act.account, acct2);
    assert_eq!(ping_act.name, Name::from_str("ping").unwrap());
    let (out_p, ret_p, _, pong_inlines) = invoke_one(
        &mut state,
        &peer_mod,
        acct2,
        acct2,
        "ping",
        acct1,
        ping_act.data,
        false,
        &[acct1],
        Vec::new(),
    )?;
    assert_eq!(out_p, ExecutionOutcome::Completed);
    assert_eq!(ret_p.len(), 32);
    assert_eq!(pong_inlines.len(), 1);

    // Nested inline callback acct1::pong
    let pong_act = Action::from_fc_bytes(&pong_inlines[0]).context("decode inline pong")?;
    assert_eq!(pong_act.account, acct1);
    assert_eq!(pong_act.name, Name::from_str("pong").unwrap());
    let (out_cb, ret_cb, _, _) = invoke_one(
        &mut state,
        &prim_mod,
        acct1,
        acct1,
        "pong",
        acct2,
        pong_act.data,
        false,
        &[acct2],
        Vec::new(),
    )?;
    assert_eq!(out_cb, ExecutionOutcome::Completed);
    assert_eq!(ret_cb.len(), 32);
    results.push(LocalCaseResult {
        name: "lockstep:xcall+notify+ping+pong".into(),
        passed: true,
        detail: format!(
            "wasmi==winch==cranelift xcall={} ping={} pong={}",
            hex::encode(&ret_x[..4]),
            hex::encode(&ret_p[..4]),
            hex::encode(&ret_cb[..4])
        ),
    });

    // 6. Context-free action `cfa`
    let cfd_payload = b"antelope-rust-context-free-data-payload".to_vec();
    let cfd_hash = sha256_checksum(&cfd_payload);
    let (out_cfa, _, _, _) = invoke_one(
        &mut state,
        &prim_mod,
        acct1,
        acct1,
        "cfa",
        Name::EMPTY,
        cfd_hash.0.to_vec(),
        true,
        &[],
        vec![cfd_payload],
    )?;
    assert_eq!(out_cfa, ExecutionOutcome::Completed);
    results.push(LocalCaseResult {
        name: "lockstep:cfa".into(),
        passed: true,
        detail: "wasmi==winch==cranelift context-free data + assert_sha256 OK".into(),
    });

    // 7. All 14 negative runtime traps (MUST trap identically across Wasmi == Winch == Cranelift!)
    let trap_names = [
        "eosio_assert",
        "eosio_assert_code",
        "unreachable",
        "i32_div_zero",
        "i32_div_overflow",
        "i64_div_zero",
        "oob_load",
        "call_indirect_oob",
        "call_indirect_bad_sig",
        "f64_trunc_nan",
        "call_depth_overflow",
        "abort",
        "ram_payer_unauthorized",
        "db_idx_double_nan",
    ];
    for (mode, label) in trap_names.iter().enumerate() {
        let mut args = Vec::with_capacity(12);
        args.extend_from_slice(&(mode as u32).to_le_bytes());
        args.extend_from_slice(&acct2.as_u64().to_le_bytes());
        let (out, _, _, _) = invoke_one(
            &mut state,
            &prim_mod,
            acct1,
            acct1,
            "traps",
            Name::EMPTY,
            args,
            false,
            &[acct1],
            Vec::new(),
        )?;
        match out {
            ExecutionOutcome::Trapped(kind) => results.push(LocalCaseResult {
                name: format!("lockstep_trap:{mode}:{label}"),
                passed: true,
                detail: format!("wasmi==winch==cranelift trapped: {kind:?}"),
            }),
            other => bail!("trap mode {mode} ({label}) did NOT trap: {other:?}"),
        }
    }

    Ok(results)
}

//! Native `eosio` system contract action handlers (`eosio_contract.cpp:67-460`).
//!
//! In Spring (`apply_context.cpp:86-109`), native handlers execute on `receiver == eosio`
//! and `act.account == eosio` **before** any deployed `eosio` system-contract WASM runs
//! (with `setcode` skipping WASM unless `FORWARD_SETCODE` is activated).

use antelope_crypto::{
    FnDsa512PublicKey, FnDsa1024PublicKey, LmsPublicKey, MlDsa65PublicKey, sha256,
    validate_em_public_key,
};
use antelope_primitives::{
    Action, ChainSpec, Checksum256, CodecError, FcDecode, FcReader, Name, PermissionLevel,
    WirePublicKey,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::keys::{encode_permission_key, encode_permission_link_key};
use antelope_state::ram::{
    BILLABLE_SIZE_PERMISSION, BILLABLE_SIZE_PERMISSION_LINK, setabi_ram_delta, setcode_ram_delta,
};
use antelope_state::state::ChainState;
use antelope_state::tables::StorageSlot;
use antelope_state::types::{
    AccountMetadataRow, AccountRow, CodeRow, PermissionLinkRow, ResourceLimitsRow,
    ResourceUsageRow, UsageAccumulator,
};

use crate::authority::{Authority, validate_authority_key_types_for_spec, well_known_name};
use crate::controller::ChainError;
use crate::features::{FeatureSet, ProtocolFeature};
use crate::state_adapter::{
    ACCOUNT_FLAG_PRIVILEGED, ChainPermissionRow, chain_newaccount_ram_delta,
    chain_permission_billable_size, get_chain_permission, is_account_privileged,
    put_chain_permission,
};

/// Callback validating non-empty contract WASM bytecode during `eosio::setcode`.
pub type WasmValidatorFn<'a> = &'a dyn Fn(&[u8]) -> Result<(), ChainError>;

/// Context passed into [`dispatch_native_action`].
pub struct NativeActionCtx<'a, B: FinalizedBackend> {
    /// Mutable chain state inside the current transaction undo session.
    pub state: &'a mut ChainState<B>,
    /// Active protocol features at the current block.
    pub features: &'a FeatureSet,
    /// Current block number (for diagnostics and `code_object::first_block_used`).
    pub block_num: u32,
    /// Current pending block timestamp in microseconds since Unix epoch.
    pub pending_block_time_us: i64,
    /// Current pending block wire slot (`account_object::creation_date`).
    pub pending_block_slot: u32,
    /// Optional WASM validator invoked by `eosio::setcode` on non-empty code.
    pub wasm_validator: Option<WasmValidatorFn<'a>>,
}

/// Result of attempting native handler dispatch for an action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NativeDispatchOutcome {
    /// `true` iff a native handler matched `(receiver, act.account, act.name)`.
    pub handled: bool,
    /// `true` iff WASM execution must be skipped for this action (`setcode` pre-`FORWARD_SETCODE`).
    pub skip_wasm: bool,
    /// Ordered signed `(account, ram_delta)` entries to bill through the action/tx RAM tracker.
    pub ram_deltas: Vec<(Name, i64)>,
}

fn require_actor_auth(act: &Action, actor: Name, block_num: u32) -> Result<(), ChainError> {
    if act.authorization.iter().any(|a| a.actor == actor) {
        Ok(())
    } else {
        Err(ChainError::ValidationFailed {
            block_num,
            reason: format!("missing authority of {actor}"),
        })
    }
}

fn decode_err(block_num: u32, action_name: &str, err: CodecError) -> ChainError {
    ChainError::ValidationFailed {
        block_num,
        reason: format!("failed decoding native eosio::{action_name} payload: {err}"),
    }
}

/// Validates Spring `eosio::chain::validate(const authority&)` invariants
/// (`authority.hpp:309-353`):
/// - `keys.len() + accounts.len() + waits.len() <= 65_536` (`1 << 16`),
/// - `threshold > 0`,
/// - strictly ascending `keys`, `accounts`, and `waits` (zero weights ARE permitted),
/// - `waits.first().wait_sec > 0` when `waits` is non-empty,
/// - cumulative `total_weight >= threshold`.
pub fn validate_authority(auth: &Authority, block_num: u32) -> Result<(), ChainError> {
    let total_entries = auth
        .keys
        .len()
        .saturating_add(auth.accounts.len())
        .saturating_add(auth.waits.len());
    if total_entries > (1usize << 16) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!("authority entry count {total_entries} exceeds 65536"),
        });
    }
    if auth.threshold == 0 {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "authority threshold must be > 0".into(),
        });
    }
    let mut total_weight = 0u64;
    for (idx, kw) in auth.keys.iter().enumerate() {
        if idx > 0 && auth.keys[idx - 1].key >= kw.key {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "authority keys must be strictly ascending".into(),
            });
        }
        total_weight = total_weight.saturating_add(u64::from(kw.weight));
    }
    for (idx, aw) in auth.accounts.iter().enumerate() {
        if idx > 0 && auth.accounts[idx - 1].permission >= aw.permission {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "authority accounts must be strictly ascending".into(),
            });
        }
        total_weight = total_weight.saturating_add(u64::from(aw.weight));
    }
    if auth.waits.first().is_some_and(|w| w.wait_sec == 0) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "authority wait_sec must be > 0".into(),
        });
    }
    for (idx, ww) in auth.waits.iter().enumerate() {
        if idx > 0 && auth.waits[idx - 1].wait_sec >= ww.wait_sec {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "authority waits must be strictly ascending".into(),
            });
        }
        total_weight = total_weight.saturating_add(u64::from(ww.weight));
    }
    if total_weight < u64::from(auth.threshold) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "authority total weight {total_weight} < threshold {}",
                auth.threshold
            ),
        });
    }
    Ok(())
}

fn validate_authority_precondition<B: FinalizedBackend>(
    state: &ChainState<B>,
    auth: &Authority,
    block_num: u32,
) -> Result<(), ChainError> {
    let owner = well_known_name("owner");
    let active = well_known_name("active");
    let eosio_code = well_known_name("eosio.code");
    for a in &auth.accounts {
        if state.get_account(a.permission.actor.as_u64())?.is_none() {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "authority references non-existent account {}",
                    a.permission.actor
                ),
            });
        }
        if a.permission.permission == owner
            || a.permission.permission == active
            || a.permission.permission == eosio_code
        {
            continue;
        }
        if get_chain_permission(
            state,
            a.permission.actor.as_u64(),
            a.permission.permission.as_u64(),
        )?
        .is_none()
        {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "authority references non-existent permission {}@{}",
                    a.permission.actor, a.permission.permission
                ),
            });
        }
    }
    Ok(())
}

/// Dispatches native `eosio` system contract actions (`eosio_contract.cpp`).
pub fn dispatch_native_action<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    receiver: Name,
    act: &Action,
) -> Result<NativeDispatchOutcome, ChainError> {
    dispatch_native_action_inner(ctx, None, receiver, act)
}

/// Dispatches native `eosio` system contract actions while strictly enforcing
/// `spec.extensions.key_types` on `newaccount` / `updateauth` authorities.
pub fn dispatch_native_action_for_spec<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: &ChainSpec,
    receiver: Name,
    act: &Action,
) -> Result<NativeDispatchOutcome, ChainError> {
    dispatch_native_action_inner(ctx, Some(spec), receiver, act)
}

fn validate_authority_keys_policy(
    auth: &Authority,
    spec: Option<&ChainSpec>,
    features: &FeatureSet,
    block_num: u32,
) -> Result<(), ChainError> {
    if let Some(chain_spec) = spec {
        return validate_authority_key_types_for_spec(auth, chain_spec, block_num);
    }
    let allow_em_ed = features.has_custom_feature("em_ed_keys");
    let allow_pq = features.is_pq_signatures_enabled();
    for kw in &auth.keys {
        match &kw.key {
            WirePublicKey::Em(bytes) => {
                if !allow_em_ed {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "EM key type is not enabled".into(),
                    });
                }
                validate_em_public_key(bytes).map_err(|e| ChainError::ValidationFailed {
                    block_num,
                    reason: format!("invalid EM public key: {e}"),
                })?;
            }
            WirePublicKey::Ed(_) if !allow_em_ed => {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "ED key type is not enabled".into(),
                });
            }
            WirePublicKey::MlDsa(_) if !allow_pq => {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "MLDSA key type is not enabled".into(),
                });
            }
            WirePublicKey::MlDsa65(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "MLDSA65 key type is not enabled".into(),
                    });
                }
                MlDsa65PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid ML-DSA-65 public key: {e}"),
                    }
                })?;
            }
            WirePublicKey::FnDsa512(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "FNDSA512 key type is not enabled".into(),
                    });
                }
                FnDsa512PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid FN-DSA-512 public key: {e}"),
                    }
                })?;
            }
            WirePublicKey::FnDsa1024(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "FNDSA1024 key type is not enabled".into(),
                    });
                }
                FnDsa1024PublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid FN-DSA-1024 public key: {e}"),
                    }
                })?;
            }
            WirePublicKey::Lms(bytes) => {
                if !allow_pq {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: "LMS key type is not enabled".into(),
                    });
                }
                LmsPublicKey::from_slice(bytes.as_slice()).map_err(|e| {
                    ChainError::ValidationFailed {
                        block_num,
                        reason: format!("invalid LMS public key: {e}"),
                    }
                })?;
            }
            // Match Alcor `authorization_manager.cpp:147-156`: curve-point validation
            // during authority storage applies only to `EM`, not `ED`.
            _ => {}
        }
    }
    Ok(())
}

fn dispatch_native_action_inner<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: Option<&ChainSpec>,
    receiver: Name,
    act: &Action,
) -> Result<NativeDispatchOutcome, ChainError> {
    let eosio = well_known_name("eosio");
    if receiver != eosio || act.account != eosio {
        return Ok(NativeDispatchOutcome::default());
    }

    let action_name = act.name;
    if action_name == well_known_name("newaccount") {
        let deltas = apply_newaccount(ctx, spec, act)?;
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: false,
            ram_deltas: deltas,
        })
    } else if action_name == well_known_name("setcode") {
        let deltas = apply_setcode(ctx, spec, act)?;
        let forward = ctx.features.is_activated(ProtocolFeature::ForwardSetcode);
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: !forward,
            ram_deltas: deltas,
        })
    } else if action_name == well_known_name("setabi") {
        let deltas = apply_setabi(ctx, act)?;
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: false,
            ram_deltas: deltas,
        })
    } else if action_name == well_known_name("updateauth") {
        let deltas = apply_updateauth(ctx, spec, act)?;
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: false,
            ram_deltas: deltas,
        })
    } else if action_name == well_known_name("deleteauth") {
        let deltas = apply_deleteauth(ctx, act)?;
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: false,
            ram_deltas: deltas,
        })
    } else if action_name == well_known_name("linkauth") {
        let deltas = apply_linkauth(ctx, act)?;
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: false,
            ram_deltas: deltas,
        })
    } else if action_name == well_known_name("unlinkauth") {
        let deltas = apply_unlinkauth(ctx, act)?;
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: false,
            ram_deltas: deltas,
        })
    } else if action_name == well_known_name("canceldelay") {
        let deltas = apply_canceldelay(ctx, act)?;
        Ok(NativeDispatchOutcome {
            handled: true,
            skip_wasm: false,
            ram_deltas: deltas,
        })
    } else {
        Ok(NativeDispatchOutcome::default())
    }
}

fn apply_newaccount<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: Option<&ChainSpec>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let creator =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;
    let name = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;
    let owner =
        Authority::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;
    let active =
        Authority::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "newaccount", e))?;

    require_actor_auth(act, creator, ctx.block_num)?;
    validate_authority(&owner, ctx.block_num)?;
    validate_authority(&active, ctx.block_num)?;
    validate_authority_keys_policy(&owner, spec, ctx.features, ctx.block_num)?;
    validate_authority_keys_policy(&active, spec, ctx.features, ctx.block_num)?;

    let name_str = name.to_string();
    if name.is_empty() || name_str.len() > 12 {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("invalid newaccount name '{name_str}'"),
        });
    }
    let creator_priv = is_account_privileged(ctx.state, creator)?;
    if !creator_priv && name_str.starts_with("eosio.") {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "only privileged accounts can create 'eosio.*' accounts".into(),
        });
    }
    if ctx.state.get_account(name.as_u64())?.is_some() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("account {name} already exists"),
        });
    }

    ctx.state.put_account(&AccountRow {
        name: name.as_u64(),
        creation_date: ctx.pending_block_slot,
        abi: Vec::new(),
    })?;
    ctx.state.put_account_metadata(&AccountMetadataRow {
        name: name.as_u64(),
        recv_sequence: 0,
        auth_sequence: 0,
        code_sequence: 0,
        abi_sequence: 0,
        code_hash: [0u8; 32],
        last_code_update: 0,
        flags: 0,
        vm_type: 0,
        vm_version: 0,
    })?;

    validate_authority_precondition(ctx.state, &owner, ctx.block_num)?;
    validate_authority_precondition(ctx.state, &active, ctx.block_num)?;

    let owner_perm = well_known_name("owner").as_u64();
    let active_perm = well_known_name("active").as_u64();

    put_chain_permission(
        ctx.state,
        &ChainPermissionRow {
            parent: 0,
            owner: name.as_u64(),
            name: owner_perm,
            last_updated: ctx.pending_block_time_us,
            last_used: ctx.pending_block_time_us,
            auth: owner.clone(),
        },
    )?;
    put_chain_permission(
        ctx.state,
        &ChainPermissionRow {
            parent: owner_perm,
            owner: name.as_u64(),
            name: active_perm,
            last_updated: ctx.pending_block_time_us,
            last_used: ctx.pending_block_time_us,
            auth: active.clone(),
        },
    )?;
    ctx.state.put_resource_limits(&ResourceLimitsRow {
        owner: name.as_u64(),
        net_weight: -1,
        cpu_weight: -1,
        ram_bytes: -1,
    })?;
    ctx.state.put_resource_usage(&ResourceUsageRow {
        owner: name.as_u64(),
        net_usage: UsageAccumulator::default(),
        cpu_usage: UsageAccumulator::default(),
        ram_usage: 0,
    })?;

    let ram_delta = chain_newaccount_ram_delta(&owner, &active);
    Ok(vec![(name, ram_delta)])
}

fn apply_setcode<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: Option<&ChainSpec>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;
    let vmtype = u8::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;
    let vmversion = u8::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;
    let code = Vec::<u8>::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setcode", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let allow_modern_profile = ctx.features.is_pq_signatures_enabled()
        || spec.is_some_and(|s| {
            s.extensions
                .custom_intrinsics
                .iter()
                .any(|n| n == "mldsa_verify" || n == "lms_verify" || n == "fndsa_verify")
        });
    let valid_profile =
        (vmtype == 0 && vmversion == 0) || (allow_modern_profile && vmtype == 0 && vmversion == 1);
    if !valid_profile {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("invalid vmtype={vmtype}/vmversion={vmversion} in setcode"),
        });
    }

    let code_hash = if code.is_empty() {
        Checksum256::ZERO
    } else {
        if let Some(validate) = ctx.wasm_validator {
            validate(&code)?;
        }
        sha256(&code)
    };

    let mut meta = ctx
        .state
        .get_account_metadata(account.as_u64())?
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("setcode account {account} metadata missing"),
        })?;
    let existing_code = meta.code_hash != [0u8; 32];
    if code.is_empty() && !existing_code {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("contract {account} is already cleared"),
        });
    }

    let mut old_len = 0usize;
    if existing_code {
        let mut old_entry = ctx
            .state
            .get_code(&meta.code_hash, meta.vm_type, meta.vm_version)?
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: "missing existing code_object during setcode".into(),
            })?;
        if old_entry.code_hash == *code_hash.as_bytes() {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("contract {account} is already running this version of code"),
            });
        }
        old_len = old_entry.code.len();
        if old_entry.code_ref_count <= 1 {
            ctx.state
                .delete_code(&meta.code_hash, meta.vm_type, meta.vm_version)?;
        } else {
            old_entry.code_ref_count -= 1;
            ctx.state.put_code(&old_entry)?;
        }
    }

    if !code.is_empty() {
        let raw_hash = *code_hash.as_bytes();
        if let Some(mut entry) = ctx.state.get_code(&raw_hash, vmtype, vmversion)? {
            entry.code_ref_count = entry.code_ref_count.saturating_add(1);
            ctx.state.put_code(&entry)?;
        } else {
            ctx.state.put_code(&CodeRow {
                code_hash: raw_hash,
                code: code.clone(),
                code_ref_count: 1,
                first_block_used: ctx.block_num,
                vm_type: vmtype,
                vm_version: vmversion,
            })?;
        }
    }

    meta.code_sequence = meta.code_sequence.saturating_add(1);
    meta.code_hash = *code_hash.as_bytes();
    meta.vm_type = vmtype;
    meta.vm_version = vmversion;
    meta.last_code_update = ctx.pending_block_time_us;
    ctx.state.put_account_metadata(&meta)?;

    let delta = setcode_ram_delta(old_len, code.len());
    Ok(if delta != 0 {
        vec![(account, delta)]
    } else {
        Vec::new()
    })
}

fn apply_setabi<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setabi", e))?;
    let abi = Vec::<u8>::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "setabi", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let mut acct =
        ctx.state
            .get_account(account.as_u64())?
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("setabi account {account} missing"),
            })?;
    let old_len = acct.abi.len();
    let new_len = abi.len();
    acct.abi = abi;
    ctx.state.put_account(&acct)?;

    let mut meta = ctx
        .state
        .get_account_metadata(account.as_u64())?
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("setabi account {account} metadata missing"),
        })?;
    meta.abi_sequence = meta.abi_sequence.saturating_add(1);
    ctx.state.put_account_metadata(&meta)?;

    let delta = setabi_ram_delta(old_len, new_len);
    Ok(if delta != 0 {
        vec![(account, delta)]
    } else {
        Vec::new()
    })
}

fn apply_updateauth<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    spec: Option<&ChainSpec>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;
    let permission =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;
    let parent = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;
    let auth =
        Authority::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "updateauth", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let perm_str = permission.to_string();
    if permission.is_empty() || perm_str.starts_with("eosio.") || permission == parent {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("invalid updateauth permission '{perm_str}' / parent '{parent}'"),
        });
    }
    if ctx.state.get_account(account.as_u64())?.is_none() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("updateauth account {account} missing"),
        });
    }
    validate_authority(&auth, ctx.block_num)?;
    validate_authority_keys_policy(&auth, spec, ctx.features, ctx.block_num)?;

    let owner = well_known_name("owner");
    let active = well_known_name("active");
    if permission == active && parent != owner {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "cannot change active authority's parent from owner".into(),
        });
    }
    if permission == owner && !parent.is_empty() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "cannot change owner authority's parent".into(),
        });
    }
    if permission != owner && parent.is_empty() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "only owner permission can have empty parent".into(),
        });
    }
    if let Some(last_wait) = auth.waits.last()
        && let Some(gp) = ctx.state.get_global_property()?
        && last_wait.wait_sec > gp.configuration.max_transaction_delay
    {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!(
                "wait delay {} exceeds max_transaction_delay {}",
                last_wait.wait_sec, gp.configuration.max_transaction_delay
            ),
        });
    }

    validate_authority_precondition(ctx.state, &auth, ctx.block_num)?;

    let parent_raw = if permission == owner {
        0u64
    } else {
        if get_chain_permission(ctx.state, account.as_u64(), parent.as_u64())?.is_none() {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!("parent permission {account}@{parent} does not exist"),
            });
        }
        parent.as_u64()
    };

    let new_size = chain_permission_billable_size(&auth) as i64;

    if let Some(mut existing) =
        get_chain_permission(ctx.state, account.as_u64(), permission.as_u64())?
    {
        if existing.parent != parent_raw {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: "changing parent authority is not supported".into(),
            });
        }
        let old_size = chain_permission_billable_size(&existing.auth) as i64;
        existing.auth = auth;
        existing.last_updated = ctx.pending_block_time_us;
        put_chain_permission(ctx.state, &existing)?;
        Ok(vec![(account, new_size - old_size)])
    } else {
        put_chain_permission(
            ctx.state,
            &ChainPermissionRow {
                parent: parent_raw,
                owner: account.as_u64(),
                name: permission.as_u64(),
                last_updated: ctx.pending_block_time_us,
                last_used: ctx.pending_block_time_us,
                auth,
            },
        )?;
        Ok(vec![(account, new_size)])
    }
}

fn apply_deleteauth<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "deleteauth", e))?;
    let permission =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "deleteauth", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    if permission == well_known_name("owner") || permission == well_known_name("active") {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("cannot delete {permission} authority"),
        });
    }

    // Check for permission links targeting this permission (`eosio_contract.cpp:343-349`).
    let owner_prefix = account.as_u64().to_be_bytes();
    let start_link = encode_permission_link_key(account.as_u64(), 0, 0);
    let mut link_entry = ctx
        .state
        .lower_bound_slot(StorageSlot::PermissionLink, &start_link)?;
    while let Some((key, _)) = link_entry {
        if key.len() != 24 || key[0..8] != owner_prefix {
            break;
        }
        let code = u64::from_be_bytes(key[8..16].try_into().expect("8 bytes"));
        let msg_type = u64::from_be_bytes(key[16..24].try_into().expect("8 bytes"));
        if let Some(link) = ctx
            .state
            .get_permission_link(account.as_u64(), code, msg_type)?
            && link.required_permission == permission.as_u64()
        {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!(
                    "cannot delete a linked authority {account}@{permission}; linked to {}::{}",
                    Name::from_raw(code),
                    Name::from_raw(msg_type)
                ),
            });
        }
        link_entry = ctx
            .state
            .upper_bound_slot(StorageSlot::PermissionLink, &key)?;
    }

    let existing = get_chain_permission(ctx.state, account.as_u64(), permission.as_u64())?
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("permission {account}@{permission} not found"),
        })?;

    // Check for child permissions (`authorization_manager.cpp:240-245`).
    let start_perm = encode_permission_key(account.as_u64(), 0);
    let mut perm_entry = ctx
        .state
        .lower_bound_slot(StorageSlot::Permission, &start_perm)?;
    while let Some((key, _)) = perm_entry {
        if key.len() != 16 || key[0..8] != owner_prefix {
            break;
        }
        let child_name = u64::from_be_bytes(key[8..16].try_into().expect("8 bytes"));
        if let Some(perm) = get_chain_permission(ctx.state, account.as_u64(), child_name)?
            && perm.parent == permission.as_u64()
        {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: format!(
                    "cannot remove permission {account}@{permission} which has child permission {}",
                    Name::from_raw(child_name)
                ),
            });
        }
        perm_entry = ctx.state.upper_bound_slot(StorageSlot::Permission, &key)?;
    }

    let old_size = chain_permission_billable_size(&existing.auth) as i64;
    ctx.state
        .delete_permission(account.as_u64(), permission.as_u64())?;
    debug_assert!(old_size >= BILLABLE_SIZE_PERMISSION as i64);
    Ok(vec![(account, -old_size)])
}

fn apply_linkauth<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;
    let code = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;
    let msg_type = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;
    let requirement =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "linkauth", e))?;

    if requirement.is_empty() {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: "required permission cannot be empty".into(),
        });
    }
    require_actor_auth(act, account, ctx.block_num)?;
    if ctx.state.get_account(account.as_u64())?.is_none()
        || ctx.state.get_account(code.as_u64())?.is_none()
    {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("linkauth references non-existent account ({account} or {code})"),
        });
    }
    if requirement != well_known_name("eosio.any")
        && get_chain_permission(ctx.state, account.as_u64(), requirement.as_u64())?.is_none()
    {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("linkauth requirement permission {account}@{requirement} missing"),
        });
    }

    if let Some(mut link) =
        ctx.state
            .get_permission_link(account.as_u64(), code.as_u64(), msg_type.as_u64())?
    {
        if link.required_permission == requirement.as_u64() {
            return Err(ChainError::ValidationFailed {
                block_num: ctx.block_num,
                reason: "linkauth new requirement matches existing requirement".into(),
            });
        }
        link.required_permission = requirement.as_u64();
        ctx.state.put_permission_link(&link)?;
        Ok(Vec::new())
    } else {
        ctx.state.put_permission_link(&PermissionLinkRow {
            account: account.as_u64(),
            code: code.as_u64(),
            message_type: msg_type.as_u64(),
            required_permission: requirement.as_u64(),
        })?;
        Ok(vec![(account, BILLABLE_SIZE_PERMISSION_LINK as i64)])
    }
}

fn apply_unlinkauth<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let account =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "unlinkauth", e))?;
    let code = Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "unlinkauth", e))?;
    let msg_type =
        Name::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "unlinkauth", e))?;

    require_actor_auth(act, account, ctx.block_num)?;
    let removed =
        ctx.state
            .delete_permission_link(account.as_u64(), code.as_u64(), msg_type.as_u64())?;
    if !removed {
        return Err(ChainError::ValidationFailed {
            block_num: ctx.block_num,
            reason: format!("no permission link found for ({account}, {code}, {msg_type})"),
        });
    }
    Ok(vec![(account, -(BILLABLE_SIZE_PERMISSION_LINK as i64))])
}

pub(crate) fn delayed_sender_id(id: &Checksum256) -> u128 {
    // Spring transaction_id_to_sender_id forms uint128(hi = _hash[3], lo = _hash[2]).
    u128::from_le_bytes(id.as_bytes()[16..].try_into().expect("last 128 bits"))
}

fn apply_canceldelay<B: FinalizedBackend>(
    ctx: &mut NativeActionCtx<'_, B>,
    act: &Action,
) -> Result<Vec<(Name, i64)>, ChainError> {
    let mut r = FcReader::new(&act.data);
    let canceling_auth = PermissionLevel::fc_decode(&mut r)
        .map_err(|e| decode_err(ctx.block_num, "canceldelay", e))?;
    let trx_id =
        Checksum256::fc_decode(&mut r).map_err(|e| decode_err(ctx.block_num, "canceldelay", e))?;
    require_actor_auth(act, canceling_auth.actor, ctx.block_num)?;
    if ctx
        .features
        .is_activated(ProtocolFeature::DisableDeferredTrxsStage1)
    {
        return Ok(Vec::new());
    }
    // Authorization has checked the original transaction. Only delayed user
    // inputs have a null sender. Never cancel a contract's generated row.
    let Some(row) = ctx
        .state
        .get_generated_transaction_by_sender_id(0, delayed_sender_id(&trx_id))?
    else {
        return Ok(Vec::new());
    };
    ctx.state.delete_generated_transaction(&row.trx_id)?;
    let refund = antelope_state::generated_trx_billable_size(row.packed_trx.len()) as i64;
    Ok(vec![(Name::from_raw(row.payer), -refund)])
}

/// Ensures `account_metadata_object::flags` privileged helper constant matches Spring.
pub const fn is_privileged_flag(flags: u32) -> bool {
    (flags & ACCOUNT_FLAG_PRIVILEGED) != 0
}

#[cfg(test)]
mod tests {
    use antelope_primitives::{FcEncode, FcWriter, KeyWeight, WirePublicKey};
    use antelope_state::ReversibleLimits;
    use antelope_state::types::PermissionRow;

    use super::*;
    use crate::state_adapter::chain_authority_to_state;

    #[test]
    fn canceldelay_refunds_only_delayed_inputs_before_disable_stage_one() {
        use antelope_state::types::GeneratedTransactionRow;
        let alice = well_known_name("alice");
        let eosio = well_known_name("eosio");
        let id = Checksum256(std::array::from_fn(|i| i as u8));
        let sender_id = 0x1f1e1d1c_1b1a1918_17161514_13121110;
        assert_eq!(delayed_sender_id(&id), sender_id);
        let auth = PermissionLevel {
            actor: alice,
            permission: well_known_name("active"),
        };
        let mut data = FcWriter::new();
        auth.fc_encode(&mut data).unwrap();
        id.fc_encode(&mut data).unwrap();
        let action = Action {
            account: eosio,
            name: well_known_name("canceldelay"),
            authorization: vec![auth],
            data: data.into_bytes(),
        };
        for disabled in [false, true] {
            let mut state = ChainState::new_in_memory(ReversibleLimits::default());
            let mut features = FeatureSet::empty();
            if disabled {
                features
                    .activate(ProtocolFeature::DisableDeferredTrxsStage1, 1)
                    .unwrap();
            }
            let row = GeneratedTransactionRow {
                trx_id: id.0,
                sender: 0,
                sender_id,
                payer: alice.as_u64(),
                published: 1_000_000,
                delay_until: 2_000_000,
                expiration: 3_000_000,
                packed_trx: vec![42; 10],
            };
            state.put_generated_transaction(&row).unwrap();
            // Same sender ID, different sender. A native cancellation must
            // never remove the entry created by an unrelated contract.
            state
                .put_generated_transaction(&GeneratedTransactionRow {
                    trx_id: [0x42; 32],
                    sender: alice.as_u64(),
                    ..row
                })
                .unwrap();
            let mut ctx = NativeActionCtx {
                state: &mut state,
                features: &features,
                block_num: 2,
                pending_block_time_us: 1_500_000,
                pending_block_slot: 3,
                wasm_validator: None,
            };
            let result = dispatch_native_action(&mut ctx, eosio, &action).unwrap();
            assert!(result.handled);
            if disabled {
                assert!(result.ram_deltas.is_empty());
            } else {
                assert_eq!(
                    result.ram_deltas,
                    [(
                        alice,
                        -(antelope_state::generated_trx_billable_size(10) as i64)
                    )]
                );
            }
            assert_eq!(
                ctx.state
                    .get_generated_transaction(&id.0)
                    .unwrap()
                    .is_some(),
                disabled
            );
            assert!(
                ctx.state
                    .get_generated_transaction(&[0x42; 32])
                    .unwrap()
                    .is_some()
            );
            assert!(
                dispatch_native_action(&mut ctx, eosio, &action)
                    .unwrap()
                    .ram_deltas
                    .is_empty()
            );
        }
    }

    #[test]
    fn native_newaccount_updateauth_linkauth_unlinkauth_setcode_setabi_roundtrip() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let eosio = well_known_name("eosio");
        let alice = well_known_name("alice");
        let active = well_known_name("active");
        let claim = well_known_name("claim");

        state
            .put_account(&AccountRow {
                name: eosio.as_u64(),
                creation_date: 0,
                abi: vec![],
            })
            .unwrap();
        state
            .put_account_metadata(&AccountMetadataRow {
                name: eosio.as_u64(),
                recv_sequence: 0,
                auth_sequence: 0,
                code_sequence: 0,
                abi_sequence: 0,
                code_hash: [0u8; 32],
                last_code_update: 0,
                flags: ACCOUNT_FLAG_PRIVILEGED,
                vm_type: 0,
                vm_version: 0,
            })
            .unwrap();

        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: WirePublicKey::K1([0x02; 33]),
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };

        let features = FeatureSet::all_savanna_active(1);

        // 1. newaccount(eosio, alice, auth, auth)
        let mut w = FcWriter::new();
        eosio.fc_encode(&mut w).unwrap();
        alice.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        let newacct = Action {
            account: eosio,
            name: well_known_name("newaccount"),
            authorization: vec![PermissionLevel {
                actor: eosio,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let mut ctx = NativeActionCtx {
            state: &mut state,
            features: &features,
            block_num: 10,
            pending_block_time_us: 1_000_000,
            pending_block_slot: 2,
            wasm_validator: None,
        };
        let res = dispatch_native_action(&mut ctx, eosio, &newacct).unwrap();
        assert!(res.handled);
        assert_eq!(res.ram_deltas, vec![(alice, 2724)]);
        assert!(ctx.state.get_account(alice.as_u64()).unwrap().is_some());

        // 2. updateauth creating custom permission `claim` under `active`
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        claim.fc_encode(&mut w).unwrap();
        active.fc_encode(&mut w).unwrap();
        auth.fc_encode(&mut w).unwrap();
        let upd = Action {
            account: eosio,
            name: well_known_name("updateauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &upd).unwrap();
        assert!(res.handled);
        assert_eq!(res.ram_deltas, vec![(alice, 338)]);

        // 3. linkauth + unlinkauth
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        eosio.fc_encode(&mut w).unwrap();
        well_known_name("transfer").fc_encode(&mut w).unwrap();
        claim.fc_encode(&mut w).unwrap();
        let link = Action {
            account: eosio,
            name: well_known_name("linkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &link).unwrap();
        assert_eq!(
            res.ram_deltas,
            vec![(alice, BILLABLE_SIZE_PERMISSION_LINK as i64)]
        );

        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        eosio.fc_encode(&mut w).unwrap();
        well_known_name("transfer").fc_encode(&mut w).unwrap();
        let unlink = Action {
            account: eosio,
            name: well_known_name("unlinkauth"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &unlink).unwrap();
        assert_eq!(
            res.ram_deltas,
            vec![(alice, -(BILLABLE_SIZE_PERMISSION_LINK as i64))]
        );

        // 4. setcode + setabi
        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        0u8.fc_encode(&mut w).unwrap();
        0u8.fc_encode(&mut w).unwrap();
        vec![0x00u8, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]
            .fc_encode(&mut w)
            .unwrap();
        let setcode = Action {
            account: eosio,
            name: well_known_name("setcode"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &setcode).unwrap();
        assert!(res.handled);
        assert!(!res.skip_wasm); // ForwardSetcode is active in all_savanna_active
        assert_eq!(res.ram_deltas, vec![(alice, 80)]);

        let mut w = FcWriter::new();
        alice.fc_encode(&mut w).unwrap();
        b"abi_v1".to_vec().fc_encode(&mut w).unwrap();
        let setabi = Action {
            account: eosio,
            name: well_known_name("setabi"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: active,
            }],
            data: w.into_bytes(),
        };
        let res = dispatch_native_action(&mut ctx, eosio, &setabi).unwrap();
        assert_eq!(res.ram_deltas, vec![(alice, 6)]);
    }

    #[test]
    fn fork7_validate_authority_zero_weight_wait_zero_and_entry_cap() {
        use crate::authority::{PermissionLevelWeight, WaitWeight};

        let k1 = WirePublicKey::K1([0x02; 33]);
        let k2 = WirePublicKey::K1([0x03; 33]);

        // Zero-weight entries ARE accepted in Spring as long as total_weight >= threshold.
        let zero_weight_auth = Authority {
            threshold: 1,
            keys: vec![
                KeyWeight { key: k1, weight: 0 },
                KeyWeight { key: k2, weight: 1 },
            ],
            accounts: vec![PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: well_known_name("alice"),
                    permission: well_known_name("active"),
                },
                weight: 0,
            }],
            waits: vec![WaitWeight {
                wait_sec: 10,
                weight: 0,
            }],
        };
        validate_authority(&zero_weight_auth, 1).expect("zero weights must be allowed");

        // wait_sec == 0 MUST be rejected (`authority.hpp:343-344`).
        let zero_wait = Authority {
            threshold: 1,
            keys: vec![],
            accounts: vec![],
            waits: vec![WaitWeight {
                wait_sec: 0,
                weight: 1,
            }],
        };
        assert!(validate_authority(&zero_wait, 1).is_err());

        // > 65536 total entries MUST be rejected (`authority.hpp:319-320`).
        let oversized = Authority {
            threshold: 1,
            keys: Vec::new(),
            accounts: Vec::new(),
            waits: (1..=65_537u32)
                .map(|w| WaitWeight {
                    wait_sec: w,
                    weight: 1,
                })
                .collect(),
        };
        assert!(validate_authority(&oversized, 1).is_err());
    }

    #[test]
    fn fork12_deleteauth_rejects_linked_and_parent_permissions() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let eosio = well_known_name("eosio");
        let alice = well_known_name("alice");
        let active = well_known_name("active");
        let mid = well_known_name("mid");
        let leaf = well_known_name("leaf");
        let features = FeatureSet::all_savanna_active(1);

        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: WirePublicKey::K1([0x02; 33]),
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };
        state
            .put_account(&AccountRow {
                name: alice.as_u64(),
                creation_date: 0,
                abi: vec![],
            })
            .unwrap();
        for (perm, parent) in [(active, 0u64), (mid, active.as_u64()), (leaf, mid.as_u64())] {
            state
                .put_permission(&PermissionRow {
                    parent,
                    owner: alice.as_u64(),
                    name: perm.as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: chain_authority_to_state(&auth),
                })
                .unwrap();
        }
        state
            .put_permission_link(&PermissionLinkRow {
                account: alice.as_u64(),
                code: eosio.as_u64(),
                message_type: well_known_name("transfer").as_u64(),
                required_permission: leaf.as_u64(),
            })
            .unwrap();

        let make_del = |perm: Name| {
            let mut w = FcWriter::new();
            alice.fc_encode(&mut w).unwrap();
            perm.fc_encode(&mut w).unwrap();
            Action {
                account: eosio,
                name: well_known_name("deleteauth"),
                authorization: vec![PermissionLevel {
                    actor: alice,
                    permission: active,
                }],
                data: w.into_bytes(),
            }
        };

        let mut ctx = NativeActionCtx {
            state: &mut state,
            features: &features,
            block_num: 10,
            pending_block_time_us: 1_000_000,
            pending_block_slot: 2,
            wasm_validator: None,
        };

        // Linked permission `leaf` cannot be deleted.
        assert!(dispatch_native_action(&mut ctx, eosio, &make_del(leaf)).is_err());
        // Parent permission `mid` (has child `leaf`) cannot be deleted.
        assert!(dispatch_native_action(&mut ctx, eosio, &make_del(mid)).is_err());

        // Unlink `leaf`, delete `leaf`, then `mid` can be deleted cleanly.
        ctx.state
            .delete_permission_link(
                alice.as_u64(),
                eosio.as_u64(),
                well_known_name("transfer").as_u64(),
            )
            .unwrap();
        dispatch_native_action(&mut ctx, eosio, &make_del(leaf)).unwrap();
        dispatch_native_action(&mut ctx, eosio, &make_del(mid)).unwrap();
    }
}

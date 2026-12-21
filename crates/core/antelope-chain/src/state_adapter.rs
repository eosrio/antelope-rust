//! Bridges between `antelope-state`'s 25-table [`ChainState`] and `antelope-chain`'s
//! authority, TaPoS, transaction deduplication, producer-authority, and RAM-verification logic.

use antelope_primitives::{
    Checksum256, FcDecode, FcEncode, FcReader, FcWriter, KeyWeight, Name, PermissionLevel,
    ProducerAuthority, Transaction, WirePublicKey, WireWebAuthnPublicKey, varuint32_encoded_len,
};
use antelope_state::backend::FinalizedBackend;
use antelope_state::keys::{decode_u64_key, encode_permission_key, encode_u64_key};
use antelope_state::ram::{
    BILLABLE_SIZE_KEY_WEIGHT, BILLABLE_SIZE_PERMISSION, BILLABLE_SIZE_PERMISSION_LEVEL_WEIGHT,
    BILLABLE_SIZE_WAIT_WEIGHT, OVERHEAD_PER_ACCOUNT_RAM_BYTES, generated_trx_billable_size,
};
use antelope_state::state::ChainState;
use antelope_state::store::StateError;
use antelope_state::tables::StorageSlot;
use antelope_state::types::{
    ActivatedProtocolFeature, Authority as StateAuthority, ChainConfig, ElasticLimitParameters,
    KeyWeight as StateKeyWeight, PermissionLevel as StatePermissionLevel,
    PermissionLevelWeight as StatePermissionLevelWeight, PublicKey as StatePublicKey,
    TransactionRow, UsageAccumulator, WaitWeight as StateWaitWeight,
};

use crate::authority::{
    Authority, DeferredTxLookupRecord, PermissionLevelWeight, PermissionLookup, PermissionRecord,
    WaitWeight, well_known_name,
};
use crate::controller::ChainError;
use crate::filter_lists::{MAX_GREYLIST_LIMIT, ResourceGreylist};

/// Exact Spring `config::rate_limiting_precision = 1_000_000` (`config.hpp:57`).
pub const RATE_LIMITING_PRECISION: u64 = 1_000_000;

/// Bit `0` of `account_metadata_object::flags` (`account_object.hpp:61`).
pub const ACCOUNT_FLAG_PRIVILEGED: u32 = 1;

/// Converts an `antelope-state` [`StatePublicKey`] to a wire [`WirePublicKey`].
#[must_use]
pub fn state_pubkey_to_wire(pk: &StatePublicKey) -> WirePublicKey {
    match pk {
        StatePublicKey::K1(bytes) => WirePublicKey::K1(*bytes),
        StatePublicKey::R1(bytes) => WirePublicKey::R1(*bytes),
        StatePublicKey::WebAuthn {
            point,
            user_presence,
            rpid,
        } => WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data: *point,
            user_verification_type: *user_presence,
            rpid: rpid.as_bytes().to_vec(),
        }),
    }
}

/// Converts a wire [`WirePublicKey`] to an `antelope-state` [`StatePublicKey`].
///
/// Only core Antelope key types (`K1`, `R1`, UTF-8 `WebAuthn`) exist in `hyperion_snapshot::types::PublicKey`;
/// use [`try_wire_pubkey_to_state`] or [`put_chain_permission`] when fork key types (`EM`/`ED`) or
/// non-UTF-8 WebAuthn `rpid` bytes may appear.
#[must_use]
pub fn wire_pubkey_to_state(pk: &WirePublicKey) -> StatePublicKey {
    try_wire_pubkey_to_state(pk).expect(
        "hyperion_snapshot::types::PublicKey only supports K1/R1/UTF-8 WebAuthn; use put_chain_permission for EM/ED or raw WebAuthn rpid",
    )
}

/// Fallible conversion from [`WirePublicKey`] to [`StatePublicKey`] (`None` for fork-only `EM`/`ED`
/// or non-UTF-8 WebAuthn `rpid` bytes).
#[must_use]
pub fn try_wire_pubkey_to_state(pk: &WirePublicKey) -> Option<StatePublicKey> {
    match pk {
        WirePublicKey::K1(bytes) => Some(StatePublicKey::K1(*bytes)),
        WirePublicKey::R1(bytes) => Some(StatePublicKey::R1(*bytes)),
        WirePublicKey::WebAuthn(wa) => {
            let rpid = core::str::from_utf8(&wa.rpid).ok()?.to_owned();
            Some(StatePublicKey::WebAuthn {
                point: wa.key_data,
                user_presence: wa.user_verification_type,
                rpid,
            })
        }
        WirePublicKey::Em(_)
        | WirePublicKey::Ed(_)
        | WirePublicKey::Tr(_)
        | WirePublicKey::MlDsa(_)
        | WirePublicKey::MlDsa65(_)
        | WirePublicKey::FnDsa512(_)
        | WirePublicKey::FnDsa1024(_)
        | WirePublicKey::Lms(_) => None,
    }
}

/// Full chainbase `permission_object` row supporting all [`WirePublicKey`] variants
/// (`K1`, `R1`, `WebAuthn`, plus fork extensions `EM` and `ED`), wire-identical to
/// `antelope_state::types::PermissionRow` for core key types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainPermissionRow {
    /// Parent permission name (`0` for root `owner`).
    pub parent: u64,
    /// Owning account name.
    pub owner: u64,
    /// Permission name.
    pub name: u64,
    /// Last updated timestamp in microseconds.
    pub last_updated: i64,
    /// Last used timestamp in microseconds (synchronized with `StorageSlot::PermissionUsage`).
    pub last_used: i64,
    /// Authority supporting K1/R1/WA/EM/ED keys.
    pub auth: Authority,
}

/// Computes exact `fc::raw::pack_size(shared_public_key)` matching Spring's
/// `shared_authority::get_billable_size()` (`authority.hpp:274-284`).
///
/// In Spring, `shared_public_key` is
/// `std::variant<public_key_shim (K1), r1::public_key_shim, shared_string>`.
/// WebAuthn keys are stored inside `shared_string` holding the packed `webauthn::public_key`
/// (`inner_len = key.fc_encoded_len() - 1`), so `fc::raw::pack_size(k.key)` is
/// `1 (variant tag) + varuint32(inner_len) + inner_len`.
/// Fixed-size keys (`K1`, `R1`, and fork extensions) bill `key.fc_encoded_len()` unchanged.
#[must_use]
pub fn shared_public_key_billable_len(key: &WirePublicKey) -> u64 {
    match key {
        WirePublicKey::WebAuthn(_) => {
            let inner_len = key.fc_encoded_len() - 1;
            (1 + varuint32_encoded_len(inner_len as u32) + inner_len) as u64
        }
        _ => key.fc_encoded_len() as u64,
    }
}

/// Computes exact Spring `shared_authority::get_billable_size()` (`authority.hpp:274-284`)
/// across all [`WirePublicKey`] variants (including `EM` and `ED`).
#[must_use]
pub fn chain_authority_billable_size(auth: &Authority) -> u64 {
    let accounts_size = (auth.accounts.len() as u64) * BILLABLE_SIZE_PERMISSION_LEVEL_WEIGHT;
    let waits_size = (auth.waits.len() as u64) * BILLABLE_SIZE_WAIT_WEIGHT;
    let mut keys_size = 0u64;
    for kw in &auth.keys {
        keys_size += BILLABLE_SIZE_KEY_WEIGHT;
        keys_size += shared_public_key_billable_len(&kw.key);
    }
    accounts_size + waits_size + keys_size
}

/// Computes exact Spring `permission_object` RAM charge (`288 + auth.get_billable_size()`).
#[must_use]
pub fn chain_permission_billable_size(auth: &Authority) -> u64 {
    BILLABLE_SIZE_PERMISSION + chain_authority_billable_size(auth)
}

/// Computes exact Spring `eosio::newaccount` RAM charge supporting all key types (`K1`/`R1`/`WA`/`EM`/`ED`).
#[must_use]
pub fn chain_newaccount_ram_delta(owner_auth: &Authority, active_auth: &Authority) -> i64 {
    (OVERHEAD_PER_ACCOUNT_RAM_BYTES
        + 2 * BILLABLE_SIZE_PERMISSION
        + chain_authority_billable_size(owner_auth)
        + chain_authority_billable_size(active_auth)) as i64
}

/// Reads a `permission_object` directly from `StorageSlot::Permission` (merging `last_used`
/// from `StorageSlot::PermissionUsage`), supporting both core and fork (`EM`/`ED`) key types.
pub fn get_chain_permission<B: FinalizedBackend>(
    state: &ChainState<B>,
    owner: u64,
    name: u64,
) -> Result<Option<ChainPermissionRow>, ChainError> {
    let Some(mut row) = get_chain_permission_without_usage(state, owner, name)? else {
        return Ok(None);
    };
    if let Some(usage) = state.get_permission_usage(owner, name)? {
        row.last_used = usage.last_used;
    }
    Ok(Some(row))
}

/// Decodes raw FC-serialized `StorageSlot::Permission` value bytes into a [`ChainPermissionRow`].
pub(crate) fn decode_chain_permission_bytes(raw: &[u8]) -> Result<ChainPermissionRow, ChainError> {
    let mut r = FcReader::new(raw);
    let mk_err = |e: antelope_primitives::CodecError| ChainError::ValidationFailed {
        block_num: 0,
        reason: format!("failed decoding permission_object row: {e}"),
    };
    let parent = u64::fc_decode(&mut r).map_err(mk_err)?;
    let row_owner = u64::fc_decode(&mut r).map_err(mk_err)?;
    let row_name = u64::fc_decode(&mut r).map_err(mk_err)?;
    let last_updated = i64::fc_decode(&mut r).map_err(mk_err)?;
    let last_used = i64::fc_decode(&mut r).map_err(mk_err)?;
    let auth = Authority::fc_decode(&mut r).map_err(mk_err)?;
    Ok(ChainPermissionRow {
        parent,
        owner: row_owner,
        name: row_name,
        last_updated,
        last_used,
        auth,
    })
}

/// Zero-copy read of `permission_object` from `StorageSlot::Permission` without querying
/// `StorageSlot::PermissionUsage` (used on hot authorization checks that never read `last_used`).
pub fn get_chain_permission_without_usage<B: FinalizedBackend>(
    state: &ChainState<B>,
    owner: u64,
    name: u64,
) -> Result<Option<ChainPermissionRow>, ChainError> {
    let key = encode_permission_key(owner, name);
    let mut decode_err: Option<ChainError> = None;
    let res = state.with_slot_bytes(StorageSlot::Permission, &key, |raw| {
        match decode_chain_permission_bytes(raw) {
            Ok(row) => Ok(Some(row)),
            Err(err) => {
                decode_err = Some(err);
                Ok(None)
            }
        }
    })?;
    if let Some(err) = decode_err {
        return Err(err);
    }
    Ok(res.flatten())
}

/// Writes a `permission_object` directly to `StorageSlot::Permission` (wire-identical to
/// `ChainState::put_permission` for `K1`/`R1`/`WebAuthn` while also supporting `EM`/`ED`),
/// synchronizing its paired `StorageSlot::PermissionUsage`.
pub fn put_chain_permission<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    row: &ChainPermissionRow,
) -> Result<(), ChainError> {
    let mut w = FcWriter::new();
    let err = |e: antelope_primitives::CodecError| ChainError::ValidationFailed {
        block_num: 0,
        reason: format!("failed encoding permission_object row: {e}"),
    };
    row.parent.fc_encode(&mut w).map_err(err)?;
    row.owner.fc_encode(&mut w).map_err(err)?;
    row.name.fc_encode(&mut w).map_err(err)?;
    row.last_updated.fc_encode(&mut w).map_err(err)?;
    row.last_used.fc_encode(&mut w).map_err(err)?;
    row.auth.fc_encode(&mut w).map_err(err)?;

    let key = encode_permission_key(row.owner, row.name);
    state.put_slot(StorageSlot::Permission, key.to_vec(), w.into_bytes())?;
    state.put_permission_usage(row.owner, row.name, row.last_used)?;
    Ok(())
}

/// Converts an `antelope-state` [`StateAuthority`] into an `antelope-chain` [`Authority`].
#[must_use]
pub fn state_authority_to_chain(auth: &StateAuthority) -> Authority {
    Authority {
        threshold: auth.threshold,
        keys: auth
            .keys
            .iter()
            .map(|kw| KeyWeight {
                key: state_pubkey_to_wire(&kw.key),
                weight: kw.weight,
            })
            .collect(),
        accounts: auth
            .accounts
            .iter()
            .map(|a| PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: Name::from_raw(a.permission.actor),
                    permission: Name::from_raw(a.permission.permission),
                },
                weight: a.weight,
            })
            .collect(),
        waits: auth
            .waits
            .iter()
            .map(|w| WaitWeight {
                wait_sec: w.wait_sec,
                weight: w.weight,
            })
            .collect(),
    }
}

/// Converts an `antelope-chain` [`Authority`] into an `antelope-state` [`StateAuthority`].
#[must_use]
pub fn chain_authority_to_state(auth: &Authority) -> StateAuthority {
    StateAuthority {
        threshold: auth.threshold,
        keys: auth
            .keys
            .iter()
            .map(|kw| StateKeyWeight {
                key: wire_pubkey_to_state(&kw.key),
                weight: kw.weight,
            })
            .collect(),
        accounts: auth
            .accounts
            .iter()
            .map(|a| StatePermissionLevelWeight {
                permission: StatePermissionLevel {
                    actor: a.permission.actor.as_u64(),
                    permission: a.permission.permission.as_u64(),
                },
                weight: a.weight,
            })
            .collect(),
        waits: auth
            .waits
            .iter()
            .map(|w| StateWaitWeight {
                wait_sec: w.wait_sec,
                weight: w.weight,
            })
            .collect(),
    }
}

/// Read-only [`PermissionLookup`] adapter backed by a live [`ChainState`].
pub struct StatePermissionLookup<'a, B: FinalizedBackend>(pub &'a ChainState<B>);

impl<B: FinalizedBackend> PermissionLookup for StatePermissionLookup<'_, B> {
    fn find_permission(&self, level: PermissionLevel) -> Option<PermissionRecord> {
        let row = get_chain_permission_without_usage(
            self.0,
            level.actor.as_u64(),
            level.permission.as_u64(),
        )
        .ok()??;
        let parent = if row.parent == 0 {
            None
        } else {
            Some(Name::from_raw(row.parent))
        };
        Some(PermissionRecord {
            owner: Name::from_raw(row.owner),
            name: Name::from_raw(row.name),
            parent,
            auth: row.auth,
        })
    }

    fn find_linked_permission(&self, authorizer: Name, code: Name, action: Name) -> Option<Name> {
        let row = self
            .0
            .get_permission_link(authorizer.as_u64(), code.as_u64(), action.as_u64())
            .ok()??;
        Some(Name::from_raw(row.required_permission))
    }

    fn find_deferred_transaction(&self, trx_id: &Checksum256) -> Option<DeferredTxLookupRecord> {
        let row = self.0.get_generated_transaction(trx_id.as_bytes()).ok()??;
        Some(DeferredTxLookupRecord {
            sender: Name::from_raw(row.sender),
            published_us: row.published,
            delay_until_us: row.delay_until,
            packed_trx: row.packed_trx,
        })
    }
}

/// Updates `eosio.prods@active`, `eosio.prods@prod.major`, and `eosio.prods@prod.minor`
/// to reflect the current active producer schedule (`controller.cpp:4687-4720`).
pub fn update_producers_authority<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    producers: &[ProducerAuthority],
) -> Result<(), ChainError> {
    update_producers_authority_for(state, well_known_name("eosio.prods"), producers)
}

/// Runtime-configurable variant of [`update_producers_authority`] for chains whose producer
/// virtual account is derived from `ChainSpec::identity` (e.g. `sysio.prods` vs `eosio.prods`).
pub fn update_producers_authority_for<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    prods_acct: Name,
    producers: &[ProducerAuthority],
) -> Result<(), ChainError> {
    let prods_acct = prods_acct.as_u64();
    let active_perm = well_known_name("active").as_u64();
    let major_perm = well_known_name("prod.major").as_u64();
    let minor_perm = well_known_name("prod.minor").as_u64();

    let n = producers.len() as u32;
    let calc_threshold = |num: u32, den: u32| -> u32 { (n * num) / den + 1 };

    let accounts: Vec<PermissionLevelWeight> = producers
        .iter()
        .map(|p| PermissionLevelWeight {
            permission: PermissionLevel {
                actor: p.producer_name,
                permission: Name::from_raw(active_perm),
            },
            weight: 1,
        })
        .collect();

    for (perm_name, threshold) in [
        (active_perm, calc_threshold(2, 3)),
        (major_perm, calc_threshold(1, 2)),
        (minor_perm, calc_threshold(1, 3)),
    ] {
        if let Some(mut row) = get_chain_permission(state, prods_acct, perm_name)? {
            let desired = Authority {
                threshold,
                keys: Vec::new(),
                accounts: accounts.clone(),
                waits: Vec::new(),
            };
            if row.auth != desired {
                row.auth = desired;
                put_chain_permission(state, &row)?;
            }
        }
    }

    Ok(())
}

/// Checks that `expiration_sec` is not already in the past relative to `pending_block_time_us`,
/// returning the canonical `ChainError::ValidationFailed` used by transaction execution.
pub fn check_transaction_not_expired(
    expiration_sec: u32,
    pending_block_time_us: i64,
    block_num: u32,
) -> Result<(), ChainError> {
    let exp_us = i64::from(expiration_sec) * 1_000_000;
    if exp_us < pending_block_time_us {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "transaction expired: expiration_us={exp_us} < pending_block_time_us={pending_block_time_us}"
            ),
        });
    }
    Ok(())
}

/// Checks that `expiration_sec` does not exceed `pending_block_time_us + max_transaction_lifetime_sec`,
/// returning the canonical `ChainError::ValidationFailed` used by transaction execution.
pub fn check_transaction_expiration_not_too_far(
    expiration_sec: u32,
    pending_block_time_us: i64,
    max_transaction_lifetime_sec: u32,
    block_num: u32,
) -> Result<(), ChainError> {
    let exp_us = i64::from(expiration_sec) * 1_000_000;
    let max_exp_us =
        pending_block_time_us.saturating_add(i64::from(max_transaction_lifetime_sec) * 1_000_000);
    if exp_us > max_exp_us {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "transaction expiration too far in future: expiration_us={exp_us} > max={max_exp_us}"
            ),
        });
    }
    Ok(())
}

/// Validates transaction expiration against `pending_block_time_us` and `max_transaction_lifetime_sec`
/// (`controller.cpp:5989-6003`).
pub fn validate_transaction_expiration(
    trx: &Transaction,
    pending_block_time_us: i64,
    max_transaction_lifetime_sec: u32,
    block_num: u32,
) -> Result<(), ChainError> {
    check_transaction_not_expired(trx.header.expiration, pending_block_time_us, block_num)?;
    check_transaction_expiration_not_too_far(
        trx.header.expiration,
        pending_block_time_us,
        max_transaction_lifetime_sec,
        block_num,
    )
}

/// Validates TaPoS (`ref_block_num`, `ref_block_prefix`) against `block_summary_object`
/// (`controller.cpp:6005-6012`).
pub fn validate_transaction_tapos<B: FinalizedBackend>(
    state: &ChainState<B>,
    trx: &Transaction,
    block_num: u32,
) -> Result<(), ChainError> {
    let summary = state
        .get_block_summary(trx.header.ref_block_num)?
        .ok_or_else(|| ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "missing block_summary_object for ref_block_num={}",
                trx.header.ref_block_num
            ),
        })?;
    let ref_id = Checksum256(summary.block_id);
    if !trx.header.verify_reference_block(&ref_id) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "TaPoS mismatch for ref_block_num={} prefix={} against summary block_id={ref_id}",
                trx.header.ref_block_num, trx.header.ref_block_prefix
            ),
        });
    }
    Ok(())
}

/// Enforces transaction deduplication and records `trx_id` into `transaction_object`
/// (`transaction_context.cpp:587-605`).
pub fn record_input_transaction<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    trx_id: &Checksum256,
    expiration_sec: u32,
    block_num: u32,
) -> Result<(), ChainError> {
    if state.slot_exists(StorageSlot::Transaction, trx_id.as_bytes())? {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!("duplicate transaction {trx_id}"),
        });
    }
    state.put_transaction_new(&TransactionRow {
        expiration: expiration_sec,
        trx_id: *trx_id.as_bytes(),
    })?;
    Ok(())
}

/// Verifies `account`'s current RAM usage does not exceed its `ram_bytes` quota
/// (`resource_limits.cpp:150-185`: `ram_bytes < 0` denotes unlimited RAM).
pub fn verify_account_ram_usage<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    block_num: u32,
) -> Result<(), ChainError> {
    verify_account_ram_usage_with_pending(state, account, None, block_num)
}

/// Verifies `account`'s RAM usage against its pending (if modified in the current block) or
/// committed `resource_limits_object::ram_bytes` quota (`resource_limits.cpp:242-252, 313-325`).
pub fn verify_account_ram_usage_with_pending<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    pending_limits: Option<&antelope_state::types::ResourceLimitsRow>,
    block_num: u32,
) -> Result<(), ChainError> {
    let limits = match pending_limits {
        Some(row) => *row,
        None => match state.get_resource_limits(account.as_u64())? {
            Some(row) => row,
            None => return Ok(()),
        },
    };
    if limits.ram_bytes < 0 {
        return Ok(());
    }
    let usage = state
        .get_resource_usage(account.as_u64())?
        .map_or(0u64, |u| u.ram_usage);
    if usage > limits.ram_bytes as u64 {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "account {account} has insufficient RAM: usage={usage} > limit={}",
                limits.ram_bytes
            ),
        });
    }
    Ok(())
}

/// Applies a signed RAM delta directly to `resource_usage_object::ram_usage` ONLY,
/// mirroring Spring `resource_limits_manager::add_pending_ram_usage` (`resource_limits.cpp:221-240`).
///
/// Crucially, this does NOT mutate `resource_limits_state_object::total_ram_bytes`, which in
/// Spring tracks the sum of accounts' allocated `ram_bytes` *quotas* (updated only by
/// `set_account_limits` / `process_account_limit_updates`).
pub fn add_pending_ram_usage<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    account: Name,
    ram_delta: i64,
    block_num: u32,
) -> Result<u64, ChainError> {
    if ram_delta == 0 {
        return Ok(state
            .get_resource_usage(account.as_u64())?
            .map_or(0, |u| u.ram_usage));
    }
    let mut usage = state.get_resource_usage(account.as_u64())?.ok_or_else(|| {
        ChainError::ValidationFailed {
            block_num,
            reason: format!("missing resource_usage_object for account {account}"),
        }
    })?;
    let next = if ram_delta > 0 {
        usage
            .ram_usage
            .checked_add(ram_delta as u64)
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num,
                reason: format!("RAM usage overflow for account {account}"),
            })?
    } else {
        let dec = ram_delta.unsigned_abs();
        usage
            .ram_usage
            .checked_sub(dec)
            .ok_or_else(|| ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "RAM usage underflow for account {account}: usage={} < dec={dec}",
                    usage.ram_usage
                ),
            })?
    };
    usage.ram_usage = next;
    state.put_resource_usage(&usage)?;
    Ok(next)
}

/// Exact Spring `exponential_moving_average_accumulator::average()` (`resource_limits_private.hpp:88-90`).
#[must_use]
pub const fn usage_accumulator_average(acc: &UsageAccumulator) -> u64 {
    acc.value_ex.div_ceil(RATE_LIMITING_PRECISION)
}

/// Exact Spring `exponential_moving_average_accumulator::add()` (`resource_limits_private.hpp:92-121`).
pub fn usage_accumulator_add(
    acc: &mut UsageAccumulator,
    units: u64,
    ordinal: u32,
    window_size: u32,
    block_num: u32,
) -> Result<(), ChainError> {
    if window_size == 0 {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "usage accumulator window_size cannot be 0".into(),
        });
    }
    let max_raw = u64::MAX / RATE_LIMITING_PRECISION;
    if units > max_raw {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "usage exceeds maximum representable value".into(),
        });
    }
    if u64::MAX - acc.consumed < units {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "overflow in tracked usage accumulator consumed".into(),
        });
    }

    let num = u128::from(units) * u128::from(RATE_LIMITING_PRECISION);
    let den = u128::from(window_size);
    let contrib_128 = num.div_ceil(den);
    let value_ex_contrib =
        u64::try_from(contrib_128).map_err(|_| ChainError::ValidationFailed {
            block_num,
            reason: "overflow in usage accumulator value_ex_contrib".into(),
        })?;
    if u64::MAX - acc.value_ex < value_ex_contrib {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "overflow in usage accumulator value_ex".into(),
        });
    }

    if acc.last_ordinal != ordinal {
        if ordinal < acc.last_ordinal {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "usage accumulator ordinal {ordinal} < last_ordinal {}",
                    acc.last_ordinal
                ),
            });
        }
        if u64::from(acc.last_ordinal) + u64::from(window_size) > u64::from(ordinal) {
            let delta = u64::from(ordinal - acc.last_ordinal);
            let decay_num = u64::from(window_size) - delta;
            let decay_den = u64::from(window_size);
            if decay_num != 0 && u64::MAX / decay_num < acc.value_ex {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: "overflow applying decay ratio in usage accumulator".into(),
                });
            }
            acc.value_ex = (acc.value_ex * decay_num) / decay_den;
        } else {
            acc.value_ex = 0;
        }
        acc.last_ordinal = ordinal;
        acc.consumed = usage_accumulator_average(acc);
    }

    acc.consumed += units;
    acc.value_ex += value_ex_contrib;
    Ok(())
}

/// Exact Spring `update_elastic_limit` (`resource_limits.cpp:22-30`).
#[must_use]
pub fn update_elastic_limit(
    current_limit: u64,
    average_usage: u64,
    params: &ElasticLimitParameters,
) -> u64 {
    let ratio = if average_usage > params.target {
        &params.contract_rate
    } else {
        &params.expand_rate
    };
    let scaled = if ratio.denominator == 0 {
        current_limit
    } else {
        let prod = u128::from(current_limit).saturating_mul(u128::from(ratio.numerator));
        u64::try_from(prod / u128::from(ratio.denominator)).unwrap_or(u64::MAX)
    };
    let floor = scaled.max(params.max);
    let ceil = params.max.saturating_mul(u64::from(params.max_multiplier));
    floor.min(ceil)
}

fn account_exists<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
) -> Result<bool, ChainError> {
    let key = encode_u64_key(account.as_u64());
    Ok(state.slot_exists(StorageSlot::Account, &key)?
        || state.slot_exists(StorageSlot::AccountMetadata, &key)?)
}

/// Validates referenced accounts and authorizations on `trx` matching Spring
/// `transaction_context::validate_referenced_accounts` (`transaction_context.cpp:839-881`).
///
/// Enforces:
/// - Every context-free action references an existing account and declares zero authorizations.
/// - Every regular action references an existing account; if `read_only`, declares zero auths.
/// - Every declared authorization references an existing actor account and existing permission.
/// - Non-read-only transactions declare at least one authorization (`tx_no_auths`).
pub fn validate_referenced_accounts<B: FinalizedBackend>(
    state: &ChainState<B>,
    trx: &Transaction,
    read_only: bool,
    block_num: u32,
) -> Result<(), ChainError> {
    for a in &trx.context_free_actions {
        if !account_exists(state, a.account)? {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("action's code account '{}' does not exist", a.account),
            });
        }
        if !a.authorization.is_empty() {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: "context-free actions cannot have authorizations".into(),
            });
        }
    }

    let mut one_auth = false;
    for a in &trx.actions {
        if !account_exists(state, a.account)? {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("action's code account '{}' does not exist", a.account),
            });
        }
        if read_only && !a.authorization.is_empty() {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("read-only action '{}' cannot have authorizations", a.name),
            });
        }
        for auth in &a.authorization {
            one_auth = true;
            if !account_exists(state, auth.actor)? {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: format!("action's authorizing actor '{}' does not exist", auth.actor),
                });
            }
            let perm_key = encode_permission_key(auth.actor.as_u64(), auth.permission.as_u64());
            if !state.slot_exists(StorageSlot::Permission, &perm_key)? {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "action's authorizations include a non-existent permission: {}@{}",
                        auth.actor, auth.permission
                    ),
                });
            }
        }
    }

    if !one_auth && !read_only {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "transaction must have at least one authorization".into(),
        });
    }

    Ok(())
}

/// Computes an account's objective available CPU budget (microseconds) at `pending_slot`
/// matching Spring `resource_limits_manager::get_account_cpu_limit_ex`
/// (`resource_limits.cpp:440-495`, without subjective greylisting).
///
/// Returns `Ok(None)` when the account has unlimited CPU (`cpu_weight < 0`), when
/// `total_cpu_weight == 0`, or when resource limit state/config singletons are absent.
pub fn compute_account_cpu_limit<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    pending_slot: u32,
    block_num: u32,
) -> Result<Option<u64>, ChainError> {
    let limits = state.get_resource_limits(account.as_u64())?;
    compute_account_cpu_limit_with_row(state, account, limits, pending_slot, block_num)
}

/// Effective virtual block resource limit matching Spring
/// `resource_limits_manager::get_virtual_block_{cpu,net}_limit(greylist_limit)`:
/// `min(virtual_limit, max_block_limit * greylist_limit)`.
#[inline]
fn effective_virtual_block_limit(
    virtual_limit: u64,
    max_block_limit: u64,
    greylist_limit: u32,
) -> u128 {
    let virtual_u128 = u128::from(virtual_limit);
    if greylist_limit >= MAX_GREYLIST_LIMIT {
        return virtual_u128;
    }
    let cap = u128::from(max_block_limit).saturating_mul(u128::from(greylist_limit));
    virtual_u128.min(cap)
}

/// Pending-aware variant of [`compute_account_cpu_limit`] accepting an already-resolved
/// (pending-first) `ResourceLimitsRow` (PRR-002 / PRR-012 / PRR-039).
pub fn compute_account_cpu_limit_with_row<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    limits: Option<antelope_state::types::ResourceLimitsRow>,
    pending_slot: u32,
    block_num: u32,
) -> Result<Option<u64>, ChainError> {
    compute_account_cpu_limit_with_row_and_greylist_limit(
        state,
        account,
        limits,
        pending_slot,
        block_num,
        MAX_GREYLIST_LIMIT,
    )
}

/// Pending-aware variant of [`compute_account_cpu_limit`] applying Spring's `greylist_limit`
/// multiplier (`1..=1000`) to `virtual_cpu_limit` (`resource_limits.cpp:440-495`).
pub fn compute_account_cpu_limit_with_row_and_greylist_limit<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    limits: Option<antelope_state::types::ResourceLimitsRow>,
    pending_slot: u32,
    block_num: u32,
    greylist_limit: u32,
) -> Result<Option<u64>, ChainError> {
    let (Some(rls), Some(rl_cfg)) = (
        state.get_resource_limits_state()?,
        state.get_resource_limits_config()?,
    ) else {
        return Ok(None);
    };
    let cpu_weight = limits.map_or(-1, |l| l.cpu_weight);
    if cpu_weight < 0 || rls.total_cpu_weight == 0 {
        return Ok(None);
    }
    let window_u32 = rl_cfg.account_cpu_usage_average_window;
    if window_u32 == 0 {
        return Ok(None);
    }
    let window_size = u128::from(window_u32);
    let mut acc = state
        .get_resource_usage(account.as_u64())?
        .map_or_else(UsageAccumulator::default, |u| u.cpu_usage);
    if pending_slot > acc.last_ordinal {
        usage_accumulator_add(&mut acc, 0, pending_slot, window_u32, block_num)?;
    }

    let eff_virtual = effective_virtual_block_limit(
        rls.virtual_cpu_limit,
        rl_cfg.cpu_limit_parameters.max,
        greylist_limit,
    );
    let virtual_capacity = window_size * eff_virtual;
    let max_user_use =
        (virtual_capacity * u128::from(cpu_weight as u64)) / u128::from(rls.total_cpu_weight);
    let used_in_window =
        (u128::from(acc.value_ex) * window_size).div_ceil(u128::from(RATE_LIMITING_PRECISION));
    let avail = max_user_use.saturating_sub(used_in_window);
    Ok(Some(avail.min(i64::MAX as u128) as u64))
}

/// Computes an account's objective available NET budget (bytes) at `pending_slot`
/// matching Spring `resource_limits_manager::get_account_net_limit_ex`
/// (`resource_limits.cpp:502-556`, without subjective greylisting).
///
/// Returns `Ok(None)` when the account has unlimited NET (`net_weight < 0`), when
/// `total_net_weight == 0`, or when resource limit state/config singletons are absent.
pub fn compute_account_net_limit<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    pending_slot: u32,
    block_num: u32,
) -> Result<Option<u64>, ChainError> {
    let limits = state.get_resource_limits(account.as_u64())?;
    compute_account_net_limit_with_row(state, account, limits, pending_slot, block_num)
}

/// Pending-aware variant of [`compute_account_net_limit`] accepting an already-resolved
/// (pending-first) `ResourceLimitsRow` (PRR-002).
pub fn compute_account_net_limit_with_row<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    limits: Option<antelope_state::types::ResourceLimitsRow>,
    pending_slot: u32,
    block_num: u32,
) -> Result<Option<u64>, ChainError> {
    compute_account_net_limit_with_row_and_greylist_limit(
        state,
        account,
        limits,
        pending_slot,
        block_num,
        MAX_GREYLIST_LIMIT,
    )
}

/// Pending-aware variant of [`compute_account_net_limit`] applying Spring's `greylist_limit`
/// multiplier (`1..=1000`) to `virtual_net_limit` (`resource_limits.cpp:502-556`).
pub fn compute_account_net_limit_with_row_and_greylist_limit<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
    limits: Option<antelope_state::types::ResourceLimitsRow>,
    pending_slot: u32,
    block_num: u32,
    greylist_limit: u32,
) -> Result<Option<u64>, ChainError> {
    let (Some(rls), Some(rl_cfg)) = (
        state.get_resource_limits_state()?,
        state.get_resource_limits_config()?,
    ) else {
        return Ok(None);
    };
    let net_weight = limits.map_or(-1, |l| l.net_weight);
    if net_weight < 0 || rls.total_net_weight == 0 {
        return Ok(None);
    }
    let window_u32 = rl_cfg.account_net_usage_average_window;
    if window_u32 == 0 {
        return Ok(None);
    }
    let window_size = u128::from(window_u32);
    let mut acc = state
        .get_resource_usage(account.as_u64())?
        .map_or_else(UsageAccumulator::default, |u| u.net_usage);
    if pending_slot > acc.last_ordinal {
        usage_accumulator_add(&mut acc, 0, pending_slot, window_u32, block_num)?;
    }

    let eff_virtual = effective_virtual_block_limit(
        rls.virtual_net_limit,
        rl_cfg.net_limit_parameters.max,
        greylist_limit,
    );
    let virtual_capacity = window_size * eff_virtual;
    let max_user_use =
        (virtual_capacity * u128::from(net_weight as u64)) / u128::from(rls.total_net_weight);
    let used_in_window =
        (u128::from(acc.value_ex) * window_size).div_ceil(u128::from(RATE_LIMITING_PRECISION));
    let avail = max_user_use.saturating_sub(used_in_window);
    Ok(Some(avail.min(i64::MAX as u128) as u64))
}

/// Validates objective per-block, per-transaction, transaction-header, and per-account
/// CPU and NET limits matching Spring `transaction_context::init` + `finalize` +
/// `validate_cpu_usage_to_bill` (`transaction_context.cpp:121-163, 411-447, 569-618`).
#[allow(clippy::too_many_arguments)]
pub fn validate_transaction_cpu_net_limits<B: FinalizedBackend>(
    state: &ChainState<B>,
    cfg: &ChainConfig,
    trx: &Transaction,
    billed_accounts: &[Name],
    billed_cpu_us: u64,
    check_min_cpu: bool,
    rounded_net_usage: u64,
    pending_slot: u32,
    block_num: u32,
) -> Result<(), ChainError> {
    let (block_net_limit, block_cpu_limit) = match (
        state.get_resource_limits_state()?,
        state.get_resource_limits_config()?,
    ) {
        (Some(rls), Some(rl_cfg)) => (
            rl_cfg
                .net_limit_parameters
                .max
                .saturating_sub(rls.pending_net_usage),
            rl_cfg
                .cpu_limit_parameters
                .max
                .saturating_sub(rls.pending_cpu_usage),
        ),
        _ => (cfg.max_block_net_usage, u64::from(cfg.max_block_cpu_usage)),
    };

    // Objective NET limit: min(block remaining, chain max_tx_net, trx.max_net_usage_words * 8, billed accounts).
    let mut net_limit = block_net_limit.min(u64::from(cfg.max_transaction_net_usage));
    if trx.header.max_net_usage_words.0 > 0 {
        let trx_net_limit = u64::from(trx.header.max_net_usage_words.0).saturating_mul(8);
        net_limit = net_limit.min(trx_net_limit);
    }
    for &acct in billed_accounts {
        if let Some(acct_net) = compute_account_net_limit(state, acct, pending_slot, block_num)? {
            net_limit = net_limit.min(acct_net);
        }
    }
    if rounded_net_usage > net_limit {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "transaction net usage ({rounded_net_usage} bytes) exceeds objective limit ({net_limit} bytes)"
            ),
        });
    }

    // Objective CPU minimum (`validate_cpu_usage_to_bill`, `transaction_context.cpp:571-577`).
    if check_min_cpu && billed_cpu_us < u64::from(cfg.min_transaction_cpu_usage) {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "cannot bill CPU time ({billed_cpu_us} us) less than minimum ({} us)",
                cfg.min_transaction_cpu_usage
            ),
        });
    }

    // Objective CPU limit (`transaction_context.cpp:127-162, 427-432, 583-618`).
    if billed_cpu_us > 0 {
        let mut cpu_limit = block_cpu_limit.min(u64::from(cfg.max_transaction_cpu_usage));
        if trx.header.max_cpu_usage_ms > 0 {
            let trx_cpu_limit = u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000);
            cpu_limit = cpu_limit.min(trx_cpu_limit);
        }
        for &acct in billed_accounts {
            if let Some(acct_cpu) = compute_account_cpu_limit(state, acct, pending_slot, block_num)?
            {
                cpu_limit = cpu_limit.min(acct_cpu);
            }
        }
        if billed_cpu_us > cpu_limit {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "billed CPU time ({billed_cpu_us} us) exceeds objective limit ({cpu_limit} us)"
                ),
            });
        }
    }

    Ok(())
}

/// Fused single-pass objective CPU/NET validation and usage billing using caller-cached
/// `ResourceLimitsConfigRow` and `ResourceLimitsRow` lookup — eliminates 10 redundant
/// MDBX/overlay reads per transaction while remaining bit-for-bit identical to calling
/// [`validate_transaction_cpu_net_limits`] followed by [`add_transaction_resource_usage`].
/// Result error of [`validate_and_bill_transaction_resources_cached`], separating transient
/// per-block CPU/NET budget exhaustion from permanent objective transaction/account limit failures.
#[derive(Debug)]
pub(crate) enum ResourceBillingError {
    /// Transaction satisfied its own and billed accounts' limits, but exceeded the remaining
    /// block CPU or NET budget (transient in speculative/producing execution; never charges
    /// subjective failure billing and never evicts from the pending pool on rebuild).
    BlockBudgetExhausted(ChainError),
    /// Deterministic transaction/account/greylist limit failure or storage error.
    Other(ChainError),
}

impl ResourceBillingError {
    pub(crate) fn into_chain_error(self) -> ChainError {
        match self {
            Self::BlockBudgetExhausted(e) | Self::Other(e) => e,
        }
    }
}

impl From<ChainError> for ResourceBillingError {
    fn from(err: ChainError) -> Self {
        Self::Other(err)
    }
}

impl From<StateError> for ResourceBillingError {
    fn from(err: StateError) -> Self {
        Self::Other(ChainError::from(err))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_and_bill_transaction_resources_cached<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    cfg: &ChainConfig,
    rl_cfg: Option<&antelope_state::types::ResourceLimitsConfigRow>,
    mut get_rl_limits: impl FnMut(
        &ChainState<B>,
        u64,
    ) -> Result<
        Option<antelope_state::types::ResourceLimitsRow>,
        ChainError,
    >,
    trx: &Transaction,
    billed_accounts: &[Name],
    billed_cpu_us: u64,
    check_min_cpu: bool,
    rounded_net_usage: u64,
    pending_slot: u32,
    block_num: u32,
    greylist: Option<&ResourceGreylist>,
    ignore_pending_block_usage: bool,
) -> Result<(), ResourceBillingError> {
    let active_greylist = greylist.filter(|gl| gl.is_active());
    let mut rls_opt = state.get_resource_limits_state()?;
    let (block_net_limit, block_cpu_limit) = match (rls_opt.as_ref(), rl_cfg) {
        (Some(rls), Some(rc)) => {
            if ignore_pending_block_usage {
                (rc.net_limit_parameters.max, rc.cpu_limit_parameters.max)
            } else {
                (
                    rc.net_limit_parameters
                        .max
                        .saturating_sub(rls.pending_net_usage),
                    rc.cpu_limit_parameters
                        .max
                        .saturating_sub(rls.pending_cpu_usage),
                )
            }
        }
        _ => (cfg.max_block_net_usage, u64::from(cfg.max_block_cpu_usage)),
    };

    // Fast single-account path (99.99% of post-ONLY_BILL_FIRST_AUTHORIZER transactions):
    // reads `ResourceUsage` ONCE and writes it ONCE without any heap allocation!
    if billed_accounts.len() == 1 {
        let acct = billed_accounts[0];
        let limits = get_rl_limits(state, acct.as_u64())?;
        let usage_opt = state.get_resource_usage(acct.as_u64())?;

        // 1. Objective NET limit check (plus optional speculative/producing greylist cap)
        let mut non_block_net_limit = u64::from(cfg.max_transaction_net_usage);
        if trx.header.max_net_usage_words.0 > 0 {
            let trx_net_limit = u64::from(trx.header.max_net_usage_words.0).saturating_mul(8);
            non_block_net_limit = non_block_net_limit.min(trx_net_limit);
        }
        let mut greylist_net_limit: Option<u64> = None;
        if let (Some(rls), Some(rc)) = (rls_opt.as_ref(), rl_cfg) {
            let net_weight = limits.map_or(-1, |l| l.net_weight);
            let window_u32 = rc.account_net_usage_average_window;
            if net_weight >= 0 && rls.total_net_weight != 0 && window_u32 != 0 {
                let window_size = u128::from(window_u32);
                let mut acc = usage_opt.map_or_else(UsageAccumulator::default, |u| u.net_usage);
                if pending_slot > acc.last_ordinal {
                    usage_accumulator_add(&mut acc, 0, pending_slot, window_u32, block_num)?;
                }
                let used_in_window = (u128::from(acc.value_ex) * window_size)
                    .div_ceil(u128::from(RATE_LIMITING_PRECISION));
                let virtual_capacity = window_size * u128::from(rls.virtual_net_limit);
                let max_user_use = (virtual_capacity * u128::from(net_weight as u64))
                    / u128::from(rls.total_net_weight);
                let acct_net = max_user_use
                    .saturating_sub(used_in_window)
                    .min(i64::MAX as u128) as u64;
                non_block_net_limit = non_block_net_limit.min(acct_net);

                if let Some(gl) = active_greylist
                    && let Some(gl_mult) = gl.effective_multiplier_for(acct)
                {
                    let gl_virtual = effective_virtual_block_limit(
                        rls.virtual_net_limit,
                        rc.net_limit_parameters.max,
                        gl_mult,
                    );
                    let gl_max_user_use =
                        (window_size * gl_virtual * u128::from(net_weight as u64))
                            / u128::from(rls.total_net_weight);
                    let gl_acct_net = gl_max_user_use
                        .saturating_sub(used_in_window)
                        .min(i64::MAX as u128) as u64;
                    greylist_net_limit = Some(gl_acct_net);
                }
            }
        }
        let net_limit = block_net_limit.min(non_block_net_limit);
        if rounded_net_usage > net_limit {
            let err = ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "transaction net usage ({rounded_net_usage} bytes) exceeds objective limit ({net_limit} bytes)"
                ),
            };
            return Err(if rounded_net_usage <= non_block_net_limit {
                ResourceBillingError::BlockBudgetExhausted(err)
            } else {
                ResourceBillingError::Other(err)
            });
        }
        if let Some(gl_net) = greylist_net_limit
            && rounded_net_usage > gl_net
        {
            return Err(ResourceBillingError::Other(
                ChainError::GreylistNetUsageExceeded {
                    block_num,
                    reason: format!(
                        "transaction net usage ({rounded_net_usage} bytes) exceeds greylist limit ({gl_net} bytes) for account '{acct}'"
                    ),
                },
            ));
        }

        // 2. Objective CPU minimum check
        if check_min_cpu && billed_cpu_us < u64::from(cfg.min_transaction_cpu_usage) {
            return Err(ResourceBillingError::Other(ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "cannot bill CPU time ({billed_cpu_us} us) less than minimum ({} us)",
                    cfg.min_transaction_cpu_usage
                ),
            }));
        }

        // 3. Objective CPU limit check (plus optional speculative/producing greylist cap)
        if billed_cpu_us > 0 {
            let mut non_block_cpu_limit = u64::from(cfg.max_transaction_cpu_usage);
            if trx.header.max_cpu_usage_ms > 0 {
                let trx_cpu_limit = u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000);
                non_block_cpu_limit = non_block_cpu_limit.min(trx_cpu_limit);
            }
            let mut greylist_cpu_limit: Option<u64> = None;
            if let (Some(rls), Some(rc)) = (rls_opt.as_ref(), rl_cfg) {
                let cpu_weight = limits.map_or(-1, |l| l.cpu_weight);
                let window_u32 = rc.account_cpu_usage_average_window;
                if cpu_weight >= 0 && rls.total_cpu_weight != 0 && window_u32 != 0 {
                    let window_size = u128::from(window_u32);
                    let mut acc = usage_opt.map_or_else(UsageAccumulator::default, |u| u.cpu_usage);
                    if pending_slot > acc.last_ordinal {
                        usage_accumulator_add(&mut acc, 0, pending_slot, window_u32, block_num)?;
                    }
                    let used_in_window = (u128::from(acc.value_ex) * window_size)
                        .div_ceil(u128::from(RATE_LIMITING_PRECISION));
                    let virtual_capacity = window_size * u128::from(rls.virtual_cpu_limit);
                    let max_user_use = (virtual_capacity * u128::from(cpu_weight as u64))
                        / u128::from(rls.total_cpu_weight);
                    let acct_cpu = max_user_use
                        .saturating_sub(used_in_window)
                        .min(i64::MAX as u128) as u64;
                    non_block_cpu_limit = non_block_cpu_limit.min(acct_cpu);

                    if let Some(gl) = active_greylist
                        && let Some(gl_mult) = gl.effective_multiplier_for(acct)
                    {
                        let gl_virtual = effective_virtual_block_limit(
                            rls.virtual_cpu_limit,
                            rc.cpu_limit_parameters.max,
                            gl_mult,
                        );
                        let gl_max_user_use =
                            (window_size * gl_virtual * u128::from(cpu_weight as u64))
                                / u128::from(rls.total_cpu_weight);
                        let gl_acct_cpu = gl_max_user_use
                            .saturating_sub(used_in_window)
                            .min(i64::MAX as u128) as u64;
                        greylist_cpu_limit = Some(gl_acct_cpu);
                    }
                }
            }
            let cpu_limit = block_cpu_limit.min(non_block_cpu_limit);
            if billed_cpu_us > cpu_limit {
                let err = ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "billed CPU time ({billed_cpu_us} us) exceeds objective limit ({cpu_limit} us)"
                    ),
                };
                return Err(if billed_cpu_us <= non_block_cpu_limit {
                    ResourceBillingError::BlockBudgetExhausted(err)
                } else {
                    ResourceBillingError::Other(err)
                });
            }
            if let Some(gl_cpu) = greylist_cpu_limit
                && billed_cpu_us > gl_cpu
            {
                return Err(ResourceBillingError::Other(
                    ChainError::GreylistCpuUsageExceeded {
                        block_num,
                        reason: format!(
                            "billed CPU time ({billed_cpu_us} us) exceeds greylist limit ({gl_cpu} us) for account '{acct}'"
                        ),
                    },
                ));
            }
        }

        // 4. Bill usage in one write each for `ResourceUsage` and `ResourceLimitsState`
        if let Some(rc) = rl_cfg {
            if let Some(mut usage) = usage_opt {
                usage_accumulator_add(
                    &mut usage.net_usage,
                    rounded_net_usage,
                    pending_slot,
                    rc.account_net_usage_average_window,
                    block_num,
                )?;
                usage_accumulator_add(
                    &mut usage.cpu_usage,
                    billed_cpu_us,
                    pending_slot,
                    rc.account_cpu_usage_average_window,
                    block_num,
                )?;
                state.put_resource_usage(&usage)?;
            }
            if let Some(ref mut rls) = rls_opt {
                rls.pending_cpu_usage = rls.pending_cpu_usage.saturating_add(billed_cpu_us);
                rls.pending_net_usage = rls.pending_net_usage.saturating_add(rounded_net_usage);
                state.put_resource_limits_state(rls)?;
            }
        }
        return Ok(());
    }

    // General multi-account fallback (uses `get_rl_limits` so block-pending limits apply!).
    let mut non_block_net_limit = u64::from(cfg.max_transaction_net_usage);
    if trx.header.max_net_usage_words.0 > 0 {
        let trx_net_limit = u64::from(trx.header.max_net_usage_words.0).saturating_mul(8);
        non_block_net_limit = non_block_net_limit.min(trx_net_limit);
    }
    let mut greylist_net_exceeded: Option<(Name, u64)> = None;
    for &acct in billed_accounts {
        let limits = get_rl_limits(state, acct.as_u64())?;
        if let Some(acct_net) =
            compute_account_net_limit_with_row(state, acct, limits, pending_slot, block_num)?
        {
            non_block_net_limit = non_block_net_limit.min(acct_net);
        }
        if let Some(gl) = active_greylist
            && let Some(gl_mult) = gl.effective_multiplier_for(acct)
            && let Some(gl_net) = compute_account_net_limit_with_row_and_greylist_limit(
                state,
                acct,
                limits,
                pending_slot,
                block_num,
                gl_mult,
            )?
            && rounded_net_usage > gl_net
        {
            greylist_net_exceeded.get_or_insert((acct, gl_net));
        }
    }
    let net_limit = block_net_limit.min(non_block_net_limit);
    if rounded_net_usage > net_limit {
        let err = ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "transaction net usage ({rounded_net_usage} bytes) exceeds objective limit ({net_limit} bytes)"
            ),
        };
        return Err(if rounded_net_usage <= non_block_net_limit {
            ResourceBillingError::BlockBudgetExhausted(err)
        } else {
            ResourceBillingError::Other(err)
        });
    }
    if let Some((acct, gl_net)) = greylist_net_exceeded {
        return Err(ResourceBillingError::Other(
            ChainError::GreylistNetUsageExceeded {
                block_num,
                reason: format!(
                    "transaction net usage ({rounded_net_usage} bytes) exceeds greylist limit ({gl_net} bytes) for account '{acct}'"
                ),
            },
        ));
    }
    if check_min_cpu && billed_cpu_us < u64::from(cfg.min_transaction_cpu_usage) {
        return Err(ResourceBillingError::Other(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "cannot bill CPU time ({billed_cpu_us} us) less than minimum ({} us)",
                cfg.min_transaction_cpu_usage
            ),
        }));
    }
    if billed_cpu_us > 0 {
        let mut non_block_cpu_limit = u64::from(cfg.max_transaction_cpu_usage);
        if trx.header.max_cpu_usage_ms > 0 {
            let trx_cpu_limit = u64::from(trx.header.max_cpu_usage_ms).saturating_mul(1_000);
            non_block_cpu_limit = non_block_cpu_limit.min(trx_cpu_limit);
        }
        let mut greylist_cpu_exceeded: Option<(Name, u64)> = None;
        for &acct in billed_accounts {
            let limits = get_rl_limits(state, acct.as_u64())?;
            if let Some(acct_cpu) =
                compute_account_cpu_limit_with_row(state, acct, limits, pending_slot, block_num)?
            {
                non_block_cpu_limit = non_block_cpu_limit.min(acct_cpu);
            }
            if let Some(gl) = active_greylist
                && let Some(gl_mult) = gl.effective_multiplier_for(acct)
                && let Some(gl_cpu) = compute_account_cpu_limit_with_row_and_greylist_limit(
                    state,
                    acct,
                    limits,
                    pending_slot,
                    block_num,
                    gl_mult,
                )?
                && billed_cpu_us > gl_cpu
            {
                greylist_cpu_exceeded.get_or_insert((acct, gl_cpu));
            }
        }
        let cpu_limit = block_cpu_limit.min(non_block_cpu_limit);
        if billed_cpu_us > cpu_limit {
            let err = ChainError::ValidationFailed {
                block_num,
                reason: format!(
                    "billed CPU time ({billed_cpu_us} us) exceeds objective limit ({cpu_limit} us)"
                ),
            };
            return Err(if billed_cpu_us <= non_block_cpu_limit {
                ResourceBillingError::BlockBudgetExhausted(err)
            } else {
                ResourceBillingError::Other(err)
            });
        }
        if let Some((acct, gl_cpu)) = greylist_cpu_exceeded {
            return Err(ResourceBillingError::Other(
                ChainError::GreylistCpuUsageExceeded {
                    block_num,
                    reason: format!(
                        "billed CPU time ({billed_cpu_us} us) exceeds greylist limit ({gl_cpu} us) for account '{acct}'"
                    ),
                },
            ));
        }
    }
    add_transaction_resource_usage_with_limits_opts(
        state,
        billed_accounts,
        billed_cpu_us,
        rounded_net_usage,
        pending_slot,
        block_num,
        get_rl_limits,
        ignore_pending_block_usage,
    )
}

/// Decays the CPU/NET usage of `accounts` to `time_slot` without billing anything, as Spring
/// does when a transaction starts (`resource_limits.cpp:138-147`, called from
/// `transaction_context::init`).
///
/// The values match billing in one step later, but the write must happen here: it puts the
/// payer's `resource_usage` row into the undo log before the actions run, and SHiP emits
/// modified rows in reverse order of their first modification.
pub fn update_account_usage<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    cfg: &antelope_state::types::ResourceLimitsConfigRow,
    accounts: &[Name],
    time_slot: u32,
    block_num: u32,
) -> Result<(), ChainError> {
    for &acct in accounts {
        let Some(mut usage) = state.get_resource_usage(acct.as_u64())? else {
            continue;
        };
        usage_accumulator_add(
            &mut usage.net_usage,
            0,
            time_slot,
            cfg.account_net_usage_average_window,
            block_num,
        )?;
        usage_accumulator_add(
            &mut usage.cpu_usage,
            0,
            time_slot,
            cfg.account_cpu_usage_average_window,
            block_num,
        )?;
        state.put_resource_usage(&usage)?;
    }
    Ok(())
}

/// Decays and bills CPU/NET usage for `billed_accounts` and accumulates block pending usage
/// (`resource_limits.cpp:138-219`).
pub fn add_transaction_resource_usage<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    billed_accounts: &[Name],
    cpu_usage_us: u64,
    net_usage_bytes: u64,
    time_slot: u32,
    block_num: u32,
) -> Result<(), ChainError> {
    add_transaction_resource_usage_with_limits(
        state,
        billed_accounts,
        cpu_usage_us,
        net_usage_bytes,
        time_slot,
        block_num,
        |st, owner| Ok(st.get_resource_limits(owner)?),
    )
}

/// Spring bills HardFail receipts directly via `add_transaction_usage` after
/// undoing the body and handler. Use pending-first weights from the surviving
/// block state and the receipt's explicit CPU, without a producer-side clamp.
pub(crate) fn add_transaction_resource_usage_with_limits<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    billed_accounts: &[Name],
    cpu_usage_us: u64,
    net_usage_bytes: u64,
    time_slot: u32,
    block_num: u32,
    get_limits: impl FnMut(
        &ChainState<B>,
        u64,
    ) -> Result<Option<antelope_state::types::ResourceLimitsRow>, ChainError>,
) -> Result<(), ChainError> {
    add_transaction_resource_usage_with_limits_opts(
        state,
        billed_accounts,
        cpu_usage_us,
        net_usage_bytes,
        time_slot,
        block_num,
        get_limits,
        false,
    )
    .map_err(ResourceBillingError::into_chain_error)
}

#[allow(clippy::too_many_arguments)]
fn add_transaction_resource_usage_with_limits_opts<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    billed_accounts: &[Name],
    cpu_usage_us: u64,
    net_usage_bytes: u64,
    time_slot: u32,
    block_num: u32,
    mut get_limits: impl FnMut(
        &ChainState<B>,
        u64,
    )
        -> Result<Option<antelope_state::types::ResourceLimitsRow>, ChainError>,
    ignore_pending_block_usage: bool,
) -> Result<(), ResourceBillingError> {
    let Some(cfg) = state.get_resource_limits_config()? else {
        return Ok(());
    };
    let mut limits_state = state.get_resource_limits_state()?;
    let mut updated = Vec::with_capacity(billed_accounts.len());
    for &acct in billed_accounts {
        let Some(mut usage) = state.get_resource_usage(acct.as_u64())? else {
            continue;
        };
        usage_accumulator_add(
            &mut usage.net_usage,
            net_usage_bytes,
            time_slot,
            cfg.account_net_usage_average_window,
            block_num,
        )?;
        usage_accumulator_add(
            &mut usage.cpu_usage,
            cpu_usage_us,
            time_slot,
            cfg.account_cpu_usage_average_window,
            block_num,
        )?;
        if let Some(rls) = &limits_state
            && let Some(limits) = get_limits(state, acct.as_u64())?
        {
            // add_transaction_usage floors the updated usage. The earlier
            // get_account_*_limit_ex queries round up the previous usage instead.
            let check_window = |resource: &str,
                                value_ex: u64,
                                window: u32,
                                weight: i64,
                                total: u64,
                                virtual_limit: u64| {
                if weight < 0 || total == 0 {
                    return Ok(());
                }
                let window = u128::from(window);
                let used = u128::from(value_ex) * window / u128::from(RATE_LIMITING_PRECISION);
                let capacity = u128::from(virtual_limit) * window;
                let allowed = capacity.wrapping_mul(weight as u128) / u128::from(total);
                if used > allowed {
                    return Err(ChainError::ValidationFailed {
                        block_num,
                        reason: format!(
                            "account {acct} {resource} usage in window ({used}) exceeds limit ({allowed})"
                        ),
                    });
                }
                Ok(())
            };
            check_window(
                "CPU",
                usage.cpu_usage.value_ex,
                cfg.account_cpu_usage_average_window,
                limits.cpu_weight,
                rls.total_cpu_weight,
                rls.virtual_cpu_limit,
            )?;
            check_window(
                "NET",
                usage.net_usage.value_ex,
                cfg.account_net_usage_average_window,
                limits.net_weight,
                rls.total_net_weight,
                rls.virtual_net_limit,
            )?;
        }
        updated.push(usage);
    }

    if let Some(rls) = &mut limits_state {
        if ignore_pending_block_usage {
            if cpu_usage_us > cfg.cpu_limit_parameters.max {
                return Err(ResourceBillingError::Other(ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "block CPU usage (0 + {cpu_usage_us}) exceeds limit ({})",
                        cfg.cpu_limit_parameters.max
                    ),
                }));
            }
            if net_usage_bytes > cfg.net_limit_parameters.max {
                return Err(ResourceBillingError::Other(ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "block NET usage (0 + {net_usage_bytes}) exceeds limit ({})",
                        cfg.net_limit_parameters.max
                    ),
                }));
            }
        } else {
            let charge_block = |resource: &str, pending: u64, charge: u64, max: u64| {
                pending
                    .checked_add(charge)
                    .filter(|&usage| usage <= max)
                    .ok_or_else(|| {
                        let err = ChainError::ValidationFailed {
                            block_num,
                            reason: format!(
                                "block {resource} usage ({pending} + {charge}) exceeds limit ({max})"
                            ),
                        };
                        if charge <= max {
                            ResourceBillingError::BlockBudgetExhausted(err)
                        } else {
                            ResourceBillingError::Other(err)
                        }
                    })
            };
            rls.pending_cpu_usage = charge_block(
                "CPU",
                rls.pending_cpu_usage,
                cpu_usage_us,
                cfg.cpu_limit_parameters.max,
            )?;
            rls.pending_net_usage = charge_block(
                "NET",
                rls.pending_net_usage,
                net_usage_bytes,
                cfg.net_limit_parameters.max,
            )?;
        }
    }
    // An over-budget receipt must leave all payer rows and block counters intact.
    for usage in updated {
        state.put_resource_usage(&usage)?;
    }
    if let Some(rls) = limits_state {
        state.put_resource_limits_state(&rls)?;
    }
    Ok(())
}

/// Exact Spring `EOS_PERCENT(value, percentage)` (`config.hpp:163-165`).
#[inline]
#[must_use]
pub const fn eos_percent(value: u64, percentage: u32) -> u64 {
    ((value as u128).saturating_mul(percentage as u128) / 10_000u128) as u64
}

/// Folds all block-scoped pending `set_resource_limits` updates into committed
/// `resource_limits_object` rows and `resource_limits_state_object` totals, matching
/// Spring `resource_limits_manager::process_account_limit_updates()`
/// (`resource_limits.cpp:335-378`, PRR-002).
pub fn process_account_limit_updates<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    pending_updates: &std::collections::BTreeMap<u64, antelope_state::types::ResourceLimitsRow>,
    block_num: u32,
) -> Result<(), ChainError> {
    if pending_updates.is_empty() {
        return Ok(());
    }
    let mut rls = state.get_resource_limits_state()?;
    let update_state_and_value = |total: &mut u64,
                                  value: &mut i64,
                                  pending_value: i64,
                                  which: &str|
     -> Result<(), ChainError> {
        if *value > 0 {
            let old_u64 = *value as u64;
            *total = total
                .checked_sub(old_u64)
                .ok_or_else(|| ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "resource_limits_state underflow reverting old {which} ({old_u64})"
                    ),
                })?;
        }
        if pending_value > 0 {
            let new_u64 = pending_value as u64;
            *total = total
                .checked_add(new_u64)
                .ok_or_else(|| ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "resource_limits_state overflow applying new {which} ({new_u64})"
                    ),
                })?;
        }
        *value = pending_value;
        Ok(())
    };

    for (&owner, pending_row) in pending_updates {
        let mut actual =
            state
                .get_resource_limits(owner)?
                .unwrap_or(antelope_state::types::ResourceLimitsRow {
                    owner,
                    net_weight: -1,
                    cpu_weight: -1,
                    ram_bytes: -1,
                });
        if let Some(ref mut rso) = rls {
            update_state_and_value(
                &mut rso.total_ram_bytes,
                &mut actual.ram_bytes,
                pending_row.ram_bytes,
                "ram_bytes",
            )?;
            update_state_and_value(
                &mut rso.total_cpu_weight,
                &mut actual.cpu_weight,
                pending_row.cpu_weight,
                "cpu_weight",
            )?;
            update_state_and_value(
                &mut rso.total_net_weight,
                &mut actual.net_weight,
                pending_row.net_weight,
                "net_weight",
            )?;
        } else {
            actual.ram_bytes = pending_row.ram_bytes;
            actual.cpu_weight = pending_row.cpu_weight;
            actual.net_weight = pending_row.net_weight;
        }
        state.put_resource_limits(&actual)?;
    }

    if let Some(ref rso) = rls {
        state.put_resource_limits_state(rso)?;
    }
    Ok(())
}

/// Synchronizes `resource_limits_config_object` elastic CPU/NET block parameters from
/// `global_property_object.configuration`, matching Spring `controller.cpp:3439-3449` and
/// `resource_limits_manager::set_block_parameters` (`resource_limits.cpp:120-136`, PRR-018).
///
/// Writes `ResourceLimitsConfigRow` only when parameters actually differ so unchanged blocks
/// emit zero spurious state/SHiP deltas.
pub fn sync_resource_limits_block_parameters<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    cfg: &ChainConfig,
    block_interval_ms: u64,
) -> Result<(), ChainError> {
    let Some(mut rl_cfg) = state.get_resource_limits_config()? else {
        return Ok(());
    };
    let interval_ms = block_interval_ms.max(1);
    let periods = u32::try_from(60_000u64 / interval_ms).unwrap_or(120).max(1);
    let contract_rate = antelope_state::types::Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = antelope_state::types::Ratio {
        numerator: 1000,
        denominator: 999,
    };
    let cpu_params = ElasticLimitParameters {
        target: eos_percent(
            u64::from(cfg.max_block_cpu_usage),
            cfg.target_block_cpu_usage_pct,
        ),
        max: u64::from(cfg.max_block_cpu_usage),
        periods,
        max_multiplier: 1000,
        contract_rate,
        expand_rate,
    };
    let net_params = ElasticLimitParameters {
        target: eos_percent(cfg.max_block_net_usage, cfg.target_block_net_usage_pct),
        max: cfg.max_block_net_usage,
        periods,
        max_multiplier: 1000,
        contract_rate,
        expand_rate,
    };
    if rl_cfg.cpu_limit_parameters == cpu_params && rl_cfg.net_limit_parameters == net_params {
        return Ok(());
    }
    rl_cfg.cpu_limit_parameters = cpu_params;
    rl_cfg.net_limit_parameters = net_params;
    state.put_resource_limits_config(&rl_cfg)?;
    Ok(())
}

/// Finalizes per-block elastic CPU/NET usage accumulators (`resource_limits.cpp:380-401`).
pub fn process_block_resource_usage<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    block_num: u32,
) -> Result<(), ChainError> {
    let (Some(mut rls), Some(cfg)) = (
        state.get_resource_limits_state()?,
        state.get_resource_limits_config()?,
    ) else {
        return Ok(());
    };
    usage_accumulator_add(
        &mut rls.average_block_cpu_usage,
        rls.pending_cpu_usage,
        block_num,
        cfg.cpu_limit_parameters.periods,
        block_num,
    )?;
    rls.virtual_cpu_limit = update_elastic_limit(
        rls.virtual_cpu_limit,
        usage_accumulator_average(&rls.average_block_cpu_usage),
        &cfg.cpu_limit_parameters,
    );
    rls.pending_cpu_usage = 0;

    usage_accumulator_add(
        &mut rls.average_block_net_usage,
        rls.pending_net_usage,
        block_num,
        cfg.net_limit_parameters.periods,
        block_num,
    )?;
    rls.virtual_net_limit = update_elastic_limit(
        rls.virtual_net_limit,
        usage_accumulator_average(&rls.average_block_net_usage),
        &cfg.net_limit_parameters,
    );
    rls.pending_net_usage = 0;

    state.put_resource_limits_state(&rls)?;
    Ok(())
}

/// Returns `true` iff `account` has the privileged flag set in `account_metadata_object`.
pub fn is_account_privileged<B: FinalizedBackend>(
    state: &ChainState<B>,
    account: Name,
) -> Result<bool, ChainError> {
    Ok(state
        .get_account_metadata(account.as_u64())?
        .is_some_and(|m| (m.flags & ACCOUNT_FLAG_PRIVILEGED) != 0))
}

/// Validates and records newly activated protocol features into `protocol_state_object`
/// matching Spring `controller_impl::start_block` (`controller.cpp:3271-3333`):
/// - Rejects any header activation whose `preactivation_required == true` without prior
///   entry in `protocol_state_object.preactivated_protocol_features`.
/// - Rejects duplicate activations within the same block.
/// - Rejects an empty or incomplete activation list when `preactivated_protocol_features`
///   is non-empty.
/// - Clears `preactivated_protocol_features` and appends every activated digest to
///   `activated_protocol_features`.
pub fn apply_protocol_feature_activations_checked<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    features: &crate::features::FeatureSet,
    activations: &[Checksum256],
    block_num: u32,
) -> Result<(), ChainError> {
    for digest in activations {
        if !features.is_known_digest(digest) {
            return Err(ChainError::ValidationFailed {
                block_num,
                reason: format!("protocol feature with digest '{digest}' is unrecognized"),
            });
        }
    }

    let Some(mut ps) = state.get_protocol_state()? else {
        for digest in activations {
            if features.requires_preactivation(digest) {
                return Err(ChainError::ValidationFailed {
                    block_num,
                    reason: format!(
                        "attempted to activate protocol feature without prior required preactivation: {digest}"
                    ),
                });
            }
        }
        return Ok(());
    };

    let num_preactivated = ps.preactivated_protocol_features.len();
    let mut handled_all_preactivated = num_preactivated == 0;

    if !activations.is_empty() {
        let mut activated_map: std::collections::BTreeMap<[u8; 32], bool> =
            std::collections::BTreeMap::new();
        for &raw in &ps.preactivated_protocol_features {
            activated_map.insert(raw, false);
        }
        let mut num_preactivated_handled = 0usize;

        for digest in activations {
            let raw = *digest.as_bytes();
            match activated_map.entry(raw) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    if features.requires_preactivation(digest) {
                        return Err(ChainError::ValidationFailed {
                            block_num,
                            reason: format!(
                                "attempted to activate protocol feature without prior required preactivation: {digest}"
                            ),
                        });
                    }
                    v.insert(true);
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    if *o.get() {
                        return Err(ChainError::ValidationFailed {
                            block_num,
                            reason: format!(
                                "attempted duplicate activation within a single block: {digest}"
                            ),
                        });
                    }
                    *o.get_mut() = true;
                    num_preactivated_handled += 1;
                }
            }
        }

        if num_preactivated_handled == num_preactivated {
            handled_all_preactivated = true;
        }
    }

    if !handled_all_preactivated {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "There are pre-activated protocol features that were not activated at the start of this block".into(),
        });
    }

    if !activations.is_empty() {
        ps.preactivated_protocol_features.clear();
        let mut wasm_mask = 0u32;
        for digest in activations {
            ps.activated_protocol_features
                .push(ActivatedProtocolFeature {
                    feature_digest: *digest.as_bytes(),
                    activation_block_num: block_num,
                });
            if let Some(entry) = features.registry().get_by_digest(digest) {
                wasm_mask |= entry.wasm_mask_bit();
                if let Some(effect) = entry.activation_effect()
                    && entry
                        .custom_feature_gate()
                        .is_none_or(|gate| features.has_custom_feature(gate))
                {
                    let mut ctx = ChainStateActivationContext {
                        state,
                        ps: &mut ps,
                        block_num,
                    };
                    effect(&mut ctx)?;
                }
            }
        }
        // An empty list is the existing snapshot fallback; legacy genesis supplies
        // the explicit genesis whitelist. Add newly enabled imports without removing old ones.
        if wasm_mask != 0 && !ps.whitelisted_intrinsics.is_empty() {
            for intrinsic in antelope_wasm_frontend::whitelisted_intrinsics_for_mask(wasm_mask) {
                if !ps
                    .whitelisted_intrinsics
                    .iter()
                    .any(|name| name == intrinsic)
                {
                    ps.whitelisted_intrinsics.push(intrinsic.to_owned());
                }
            }
            ps.whitelisted_intrinsics.sort_unstable();
        }
        state.put_protocol_state(&ps)?;
    }

    Ok(())
}

struct ChainStateActivationContext<'a, B: FinalizedBackend> {
    state: &'a mut ChainState<B>,
    ps: &'a mut antelope_state::types::ProtocolStateRow,
    block_num: u32,
}

impl<B: FinalizedBackend> crate::features::FeatureActivationState
    for ChainStateActivationContext<'_, B>
{
    fn block_num(&self) -> u32 {
        self.block_num
    }

    fn set_min_supported_key_types(&mut self, min_types: u32) {
        self.ps.num_supported_key_types = self.ps.num_supported_key_types.max(min_types);
    }

    fn add_whitelisted_intrinsic_preserving_defaults(&mut self, intrinsic: &str) {
        add_whitelisted_intrinsic_preserving_defaults(
            &mut self.ps.whitelisted_intrinsics,
            intrinsic,
        );
    }

    fn apply_deferred_ram_corrections(&mut self) -> Result<(), ChainError> {
        apply_deferred_ram_corrections(self.state, self.block_num)
    }

    fn remove_all_deferred_transactions(&mut self) -> Result<(), ChainError> {
        remove_all_deferred_transactions(self.state, self.block_num)
    }
}

fn apply_deferred_ram_corrections<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    block_num: u32,
) -> Result<(), ChainError> {
    let mut accounts = Vec::new();
    state.for_each_merged_in_slot(StorageSlot::AccountRamCorrection, |key, _| {
        let name = decode_u64_key(key)
            .ok_or_else(|| StateError::InvalidOperation("invalid RAM correction key".into()))?;
        accounts.push(name);
        Ok(())
    })?;
    for name in accounts {
        let row = state
            .get_account_ram_correction(name)?
            .expect("visited live correction");
        let usage = state
            .get_resource_usage(name)?
            .map_or(0, |row| row.ram_usage);
        let refund = row.ram_correction.min(usage);
        add_pending_ram_usage(state, Name::from_raw(name), -(refund as i64), block_num)?;
        state.delete_slot(StorageSlot::AccountRamCorrection, &encode_u64_key(name))?;
    }
    Ok(())
}

fn remove_all_deferred_transactions<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    block_num: u32,
) -> Result<(), ChainError> {
    let mut ids: Vec<[u8; 32]> = Vec::new();
    state.for_each_merged_in_slot(StorageSlot::GeneratedTransaction, |key, _| {
        let id = key.try_into().map_err(|_| {
            StateError::InvalidOperation("invalid generated transaction key".into())
        })?;
        ids.push(id);
        Ok(())
    })?;
    for id in ids {
        let row = state
            .get_generated_transaction(&id)?
            .expect("visited live transaction");
        let payer = Name::from_raw(row.payer);
        let refund = generated_trx_billable_size(row.packed_trx.len());
        add_pending_ram_usage(state, payer, -(refund as i64), block_num)?;
        state.delete_generated_transaction(&id)?;
    }
    Ok(())
}

fn add_whitelisted_intrinsic_preserving_defaults(whitelisted: &mut Vec<String>, intrinsic: &str) {
    if whitelisted.is_empty() {
        whitelisted.extend(
            antelope_wasm_frontend::whitelisted_intrinsics_for_mask(
                antelope_wasm_frontend::FEAT_ALL,
            )
            .into_iter()
            .map(str::to_owned),
        );
    }
    if !whitelisted.iter().any(|existing| existing == intrinsic) {
        whitelisted.push(intrinsic.to_owned());
        whitelisted.sort_unstable();
    }
}

/// Records newly activated protocol features into `protocol_state_object` (and removes them
/// from `preactivated_protocol_features` if present).
pub fn apply_protocol_feature_activations<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    activations: &[Checksum256],
    block_num: u32,
) -> Result<(), ChainError> {
    if activations.is_empty() {
        return Ok(());
    }
    let Some(mut ps) = state.get_protocol_state()? else {
        return Ok(());
    };
    let alcor_mldsa_digest = crate::features::alcor_mldsa_verify_feature_digest();
    for digest in activations {
        let raw = *digest.as_bytes();
        ps.preactivated_protocol_features.retain(|d| d != &raw);
        if !ps
            .activated_protocol_features
            .iter()
            .any(|f| f.feature_digest == raw)
        {
            ps.activated_protocol_features
                .push(ActivatedProtocolFeature {
                    feature_digest: raw,
                    activation_block_num: block_num,
                });
        }
        if *digest == alcor_mldsa_digest {
            add_whitelisted_intrinsic_preserving_defaults(
                &mut ps.whitelisted_intrinsics,
                "mldsa_verify",
            );
        }
    }
    state.put_protocol_state(&ps)?;
    Ok(())
}

/// Encodes `ChainConfig`'s v0 17-field prefix (`chain_config_v0`, `chain_config.hpp:16-59`)
/// in canonical `fc::raw` format for `get_blockchain_parameters_packed`.
pub fn encode_blockchain_parameters_v0(cfg: &ChainConfig) -> Result<Vec<u8>, ChainError> {
    let mut w = FcWriter::new();
    cfg.max_block_net_usage
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.target_block_net_usage_pct
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_transaction_net_usage
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.base_per_transaction_net_usage
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.net_usage_leeway
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.context_free_discount_net_usage_num
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.context_free_discount_net_usage_den
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_block_cpu_usage
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.target_block_cpu_usage_pct
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_transaction_cpu_usage
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.min_transaction_cpu_usage
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_transaction_lifetime
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.deferred_trx_expiration_window
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_transaction_delay
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_inline_action_size
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_inline_action_depth
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    cfg.max_authority_depth
        .fc_encode(&mut w)
        .map_err(|e| ChainError::Spec(e.to_string()))?;
    Ok(w.into_bytes())
}

/// Decodes a `chain_config_v0` buffer (`set_blockchain_parameters_packed`) into `cfg`,
/// preserving `max_action_return_value_size`.
pub fn apply_blockchain_parameters_v0(
    cfg: &mut ChainConfig,
    packed: &[u8],
    block_num: u32,
) -> Result<(), ChainError> {
    let mut r = FcReader::new(packed);
    let err = |e: antelope_primitives::CodecError| ChainError::ValidationFailed {
        block_num,
        reason: format!("invalid packed blockchain_parameters_v0: {e}"),
    };
    cfg.max_block_net_usage = u64::fc_decode(&mut r).map_err(err)?;
    cfg.target_block_net_usage_pct = u32::fc_decode(&mut r).map_err(err)?;
    cfg.max_transaction_net_usage = u32::fc_decode(&mut r).map_err(err)?;
    cfg.base_per_transaction_net_usage = u32::fc_decode(&mut r).map_err(err)?;
    cfg.net_usage_leeway = u32::fc_decode(&mut r).map_err(err)?;
    cfg.context_free_discount_net_usage_num = u32::fc_decode(&mut r).map_err(err)?;
    cfg.context_free_discount_net_usage_den = u32::fc_decode(&mut r).map_err(err)?;
    cfg.max_block_cpu_usage = u32::fc_decode(&mut r).map_err(err)?;
    cfg.target_block_cpu_usage_pct = u32::fc_decode(&mut r).map_err(err)?;
    cfg.max_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(err)?;
    cfg.min_transaction_cpu_usage = u32::fc_decode(&mut r).map_err(err)?;
    cfg.max_transaction_lifetime = u32::fc_decode(&mut r).map_err(err)?;
    cfg.deferred_trx_expiration_window = u32::fc_decode(&mut r).map_err(err)?;
    cfg.max_transaction_delay = u32::fc_decode(&mut r).map_err(err)?;
    cfg.max_inline_action_size = u32::fc_decode(&mut r).map_err(err)?;
    cfg.max_inline_action_depth = u16::fc_decode(&mut r).map_err(err)?;
    cfg.max_authority_depth = u16::fc_decode(&mut r).map_err(err)?;
    Ok(())
}

/// Exact Spring `config::percent_100 = 10_000` (`config.hpp:44`).
const CHAIN_CONFIG_PERCENT_100: u32 = 10_000;
/// Exact Spring `config::percent_1 / 10 = 10` (`config.hpp:45`, `chain_config.cpp:10,14`).
const CHAIN_CONFIG_MIN_TARGET_PCT: u32 = 10;
/// Exact Spring `config::min_net_usage_delta_between_base_and_max_for_trx = 10 * 1024` (`config.hpp:107`).
const CHAIN_CONFIG_MIN_NET_USAGE_DELTA: u32 = 10 * 1024;

/// Validates `chain_config_v0` invariants verbatim from Spring `libraries/chain/chain_config.cpp:7-40`.
pub fn validate_chain_config_v0(cfg: &ChainConfig, block_num: u32) -> Result<(), ChainError> {
    validate_config_limits(cfg, block_num)
}

fn validate_config_limits(cfg: &ChainConfig, block_num: u32) -> Result<(), ChainError> {
    let fail = |msg: &str| ChainError::ValidationFailed {
        block_num,
        reason: msg.to_owned(),
    };
    if cfg.target_block_net_usage_pct > CHAIN_CONFIG_PERCENT_100 {
        return Err(fail("target block net usage percentage cannot exceed 100%"));
    }
    if cfg.target_block_net_usage_pct < CHAIN_CONFIG_MIN_TARGET_PCT {
        return Err(fail(
            "target block net usage percentage must be at least 0.1%",
        ));
    }
    if cfg.target_block_cpu_usage_pct > CHAIN_CONFIG_PERCENT_100 {
        return Err(fail("target block cpu usage percentage cannot exceed 100%"));
    }
    if cfg.target_block_cpu_usage_pct < CHAIN_CONFIG_MIN_TARGET_PCT {
        return Err(fail(
            "target block cpu usage percentage must be at least 0.1%",
        ));
    }
    if u64::from(cfg.max_transaction_net_usage) >= cfg.max_block_net_usage {
        return Err(fail(
            "max transaction net usage must be less than max block net usage",
        ));
    }
    if cfg.max_transaction_cpu_usage >= cfg.max_block_cpu_usage {
        return Err(fail(
            "max transaction cpu usage must be less than max block cpu usage",
        ));
    }
    if cfg.base_per_transaction_net_usage >= cfg.max_transaction_net_usage {
        return Err(fail(
            "base net usage per transaction must be less than the max transaction net usage",
        ));
    }
    if cfg.max_transaction_net_usage - cfg.base_per_transaction_net_usage
        < CHAIN_CONFIG_MIN_NET_USAGE_DELTA
    {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: format!(
                "max transaction net usage must be at least {CHAIN_CONFIG_MIN_NET_USAGE_DELTA} bytes larger than base net usage per transaction"
            ),
        });
    }
    if cfg.context_free_discount_net_usage_den == 0 {
        return Err(fail(
            "net usage discount ratio for context free data cannot have a 0 denominator",
        ));
    }
    if cfg.context_free_discount_net_usage_num > cfg.context_free_discount_net_usage_den {
        return Err(fail(
            "net usage discount ratio for context free data cannot exceed 1",
        ));
    }
    if cfg.min_transaction_cpu_usage > cfg.max_transaction_cpu_usage {
        return Err(fail(
            "min transaction cpu usage cannot exceed max transaction cpu usage",
        ));
    }
    if cfg.max_transaction_cpu_usage >= (cfg.max_block_cpu_usage - cfg.min_transaction_cpu_usage) {
        return Err(fail(
            "max transaction cpu usage must be less than the difference between the max block cpu usage and the min transaction cpu usage",
        ));
    }
    if cfg.max_authority_depth < 1 {
        return Err(fail("max authority depth should be at least 1"));
    }
    Ok(())
}

/// Validates `chain_config_v1` invariants verbatim from Spring `libraries/chain/chain_config.cpp:42-46`.
pub fn validate_chain_config_v1(cfg: &ChainConfig, block_num: u32) -> Result<(), ChainError> {
    validate_packed_chain_config(cfg, block_num)
}

pub(crate) fn validate_packed_chain_config(
    cfg: &ChainConfig,
    block_num: u32,
) -> Result<(), ChainError> {
    validate_config_limits(cfg, block_num)?;
    if (cfg.max_action_return_value_size as usize) > antelope_primitives::MAX_SIZE_OF_BYTE_ARRAYS {
        return Err(ChainError::ValidationFailed {
            block_num,
            reason: "max action return value size should be less than or equal to MAX_SIZE_OF_BYTE_ARRAYS".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use antelope_primitives::{
        Action, BlockSigningAuthority, BlockSigningAuthorityV0, KeyWeight, TransactionHeader,
    };
    use antelope_state::ReversibleLimits;
    use antelope_state::types::{
        BlockSummaryRow, PermissionLinkRow, PermissionRow, Ratio, ResourceLimitsConfigRow,
        ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    };

    use super::*;
    use crate::authority::{AuthCheckConfig, check_actions_authorization};

    #[test]
    fn recording_modern_crypto_v2_digest_alone_cannot_extend_the_whitelist() {
        use antelope_state::types::ProtocolStateRow;
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let digest = crate::features::ProtocolFeature::ModernCryptoV2.default_digest();
        let original = vec!["get_action".to_owned()];
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: vec![],
                preactivated_protocol_features: vec![digest.0],
                whitelisted_intrinsics: original.clone(),
                num_supported_key_types: 2,
            })
            .unwrap();
        apply_protocol_feature_activations(&mut state, &[digest], 2).unwrap();
        let ps = state.get_protocol_state().unwrap().unwrap();
        assert_eq!(ps.activated_protocol_features[0].feature_digest, digest.0);
        assert_eq!(ps.whitelisted_intrinsics, original);
    }

    #[test]
    fn activating_deferred_features_refunds_legacy_ram() {
        use antelope_state::types::{
            AccountRamCorrectionRow, GeneratedTransactionRow, ProtocolStateRow,
        };

        use crate::features::{FeatureSet, ProtocolFeature};

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let empty_usage = UsageAccumulator {
            last_ordinal: 0,
            value_ex: 0,
            consumed: 0,
        };
        for (payer, ram_usage) in [(alice, 90), (bob, 0)] {
            state
                .put_resource_usage(&ResourceUsageRow {
                    owner: payer.as_u64(),
                    net_usage: empty_usage,
                    cpu_usage: empty_usage,
                    ram_usage,
                })
                .unwrap();
        }
        state
            .put_account_ram_correction(&AccountRamCorrectionRow {
                name: alice.as_u64(),
                ram_correction: 110,
            })
            .unwrap();
        let deferred = GeneratedTransactionRow {
            trx_id: [4; 32],
            sender: alice.as_u64(),
            sender_id: 7,
            payer: bob.as_u64(),
            delay_until: 10,
            expiration: 20,
            published: 0,
            packed_trx: vec![0; 10],
        };
        let refund = generated_trx_billable_size(deferred.packed_trx.len());
        add_pending_ram_usage(&mut state, bob, refund as i64 + 50, 1).unwrap();
        state.put_generated_transaction(&deferred).unwrap();
        let replace = ProtocolFeature::ReplaceDeferred.default_digest();
        state
            .put_protocol_state(&ProtocolStateRow {
                activated_protocol_features: vec![],
                preactivated_protocol_features: vec![replace.0],
                whitelisted_intrinsics: vec![],
                num_supported_key_types: 2,
            })
            .unwrap();
        let mut features = FeatureSet::empty();
        apply_protocol_feature_activations_checked(&mut state, &features, &[replace], 2).unwrap();
        assert_eq!(
            state
                .get_resource_usage(alice.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            0
        );
        assert!(
            state
                .get_account_ram_correction(alice.as_u64())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            state
                .get_resource_usage(bob.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            refund + 50
        );

        features.activate_digest_at(replace, 2).unwrap();
        let mut ps = state.get_protocol_state().unwrap().unwrap();
        let disable = ProtocolFeature::DisableDeferredTrxsStage2.default_digest();
        ps.preactivated_protocol_features.push(disable.0);
        state.put_protocol_state(&ps).unwrap();
        apply_protocol_feature_activations_checked(&mut state, &features, &[disable], 3).unwrap();
        assert_eq!(
            state
                .get_resource_usage(bob.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            50
        );
        assert!(
            state
                .get_generated_transaction(&deferred.trx_id)
                .unwrap()
                .is_none()
        );
        assert!(
            state
                .get_generated_transaction_by_sender_id(deferred.sender, deferred.sender_id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn state_permission_lookup_and_producers_authority_update() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");
        let eosio = well_known_name("eosio");
        let prods = well_known_name("eosio.prods");
        let active = well_known_name("active");
        let claim = well_known_name("bprewards");
        let claim_act = well_known_name("claimrewards");
        let key = WirePublicKey::K1([0x02; 33]);

        // Seed alice@active + alice@bprewards + link(alice, eosio, claimrewards -> bprewards)
        state
            .put_permission(&PermissionRow {
                parent: 0,
                owner: alice.as_u64(),
                name: active.as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: chain_authority_to_state(&Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: WirePublicKey::K1([0x03; 33]),
                        weight: 1,
                    }],
                    accounts: vec![],
                    waits: vec![],
                }),
            })
            .unwrap();
        state
            .put_permission(&PermissionRow {
                parent: active.as_u64(),
                owner: alice.as_u64(),
                name: claim.as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: chain_authority_to_state(&Authority {
                    threshold: 1,
                    keys: vec![KeyWeight {
                        key: key.clone(),
                        weight: 1,
                    }],
                    accounts: vec![],
                    waits: vec![],
                }),
            })
            .unwrap();
        state
            .put_permission_link(&PermissionLinkRow {
                account: alice.as_u64(),
                code: eosio.as_u64(),
                message_type: claim_act.as_u64(),
                required_permission: claim.as_u64(),
            })
            .unwrap();

        let lookup = StatePermissionLookup(&state);
        let actions = vec![Action {
            account: eosio,
            name: claim_act,
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: claim,
            }],
            data: vec![],
        }];
        let mut provided = BTreeSet::new();
        provided.insert(key);
        let empty_perms = BTreeSet::new();
        let cfg = AuthCheckConfig {
            max_authority_depth: 6,
            max_transaction_delay_sec: 3_888_000,
            provided_delay_us: 0,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: true,
            block_num: 10,
        };
        check_actions_authorization(
            &lookup,
            &actions,
            &provided,
            &empty_perms,
            &empty_perms,
            &cfg,
        )
        .unwrap();

        // Seed eosio.prods permissions and verify 21-producer threshold updates (15, 11, 8)
        for perm in ["active", "prod.major", "prod.minor"] {
            state
                .put_permission(&PermissionRow {
                    parent: 0,
                    owner: prods.as_u64(),
                    name: well_known_name(perm).as_u64(),
                    last_updated: 0,
                    last_used: 0,
                    auth: StateAuthority::default(),
                })
                .unwrap();
        }
        let producers: Vec<ProducerAuthority> = (1..=21u64)
            .map(|i| ProducerAuthority {
                producer_name: Name::from_raw(i),
                authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                    threshold: 1,
                    keys: vec![],
                }),
            })
            .collect();
        update_producers_authority(&mut state, &producers).unwrap();
        assert_eq!(
            state
                .get_permission(prods.as_u64(), active.as_u64())
                .unwrap()
                .unwrap()
                .auth
                .threshold,
            15
        );
        assert_eq!(
            state
                .get_permission(prods.as_u64(), well_known_name("prod.major").as_u64())
                .unwrap()
                .unwrap()
                .auth
                .threshold,
            11
        );
        assert_eq!(
            state
                .get_permission(prods.as_u64(), well_known_name("prod.minor").as_u64())
                .unwrap()
                .unwrap()
                .auth
                .threshold,
            8
        );
    }

    #[test]
    fn tapos_expiration_dedup_ram_and_elastic_resource_limits() {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");

        // TaPoS + expiration + dedup
        let mut ref_id_bytes = [0u8; 32];
        ref_id_bytes[..4].copy_from_slice(&42u32.to_be_bytes());
        ref_id_bytes[8..12].copy_from_slice(&0x1122_3344u32.to_le_bytes());
        let ref_id = Checksum256::from_bytes(ref_id_bytes);
        state
            .put_block_summary(
                42,
                &BlockSummaryRow {
                    block_id: ref_id_bytes,
                },
            )
            .unwrap();

        let mut header = TransactionHeader {
            expiration: 1_000,
            ..Default::default()
        };
        header.set_reference_block(&ref_id);
        let trx = Transaction {
            header,
            context_free_actions: vec![],
            actions: vec![],
            transaction_extensions: vec![],
        };
        validate_transaction_expiration(&trx, 950_000_000, 3600, 43).unwrap();
        assert!(validate_transaction_expiration(&trx, 1_000_500_000, 3600, 43).is_err());
        validate_transaction_tapos(&state, &trx, 43).unwrap();

        let trx_id = trx.id().unwrap();
        record_input_transaction(&mut state, &trx_id, 1_000, 43).unwrap();
        assert!(record_input_transaction(&mut state, &trx_id, 1_000, 43).is_err());

        // Pending RAM usage MUST NOT mutate total_ram_bytes!
        state
            .put_resource_limits_state(&ResourceLimitsStateRow {
                total_ram_bytes: 99_999,
                virtual_cpu_limit: 200_000,
                virtual_net_limit: 1_048_576,
                ..Default::default()
            })
            .unwrap();
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow {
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
            })
            .unwrap();
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: alice.as_u64(),
                net_weight: 100,
                cpu_weight: 100,
                ram_bytes: 2_048,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: alice.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 1_000,
            })
            .unwrap();

        assert_eq!(
            add_pending_ram_usage(&mut state, alice, 500, 43).unwrap(),
            1_500
        );
        verify_account_ram_usage(&state, alice, 43).unwrap();
        assert_eq!(
            state
                .get_resource_limits_state()
                .unwrap()
                .unwrap()
                .total_ram_bytes,
            99_999
        );
        assert_eq!(
            add_pending_ram_usage(&mut state, alice, 600, 43).unwrap(),
            2_100
        );
        assert!(verify_account_ram_usage(&state, alice, 43).is_err());

        // Elastic block usage update expands virtual limits when block is uncongested
        add_transaction_resource_usage(&mut state, &[alice], 500, 104, 10, 43).unwrap();
        process_block_resource_usage(&mut state, 43).unwrap();
        let rls = state.get_resource_limits_state().unwrap().unwrap();
        assert_eq!(rls.pending_cpu_usage, 0);
        assert_eq!(rls.pending_net_usage, 0);
        assert!(rls.virtual_cpu_limit > 200_000);
        assert!(rls.virtual_net_limit > 1_048_576);
    }

    fn hard_fail_state() -> ChainState<antelope_state::MemBackend> {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let parameters = ElasticLimitParameters {
            max: 20,
            ..Default::default()
        };
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: parameters,
                net_limit_parameters: parameters,
                account_cpu_usage_average_window: 3,
                account_net_usage_average_window: 3,
            })
            .unwrap();
        state
            .put_resource_limits_state(&ResourceLimitsStateRow {
                pending_cpu_usage: 3,
                total_cpu_weight: 3,
                total_net_weight: 3,
                virtual_cpu_limit: 10,
                virtual_net_limit: 10,
                ..Default::default()
            })
            .unwrap();
        for (account, weight) in [("alice", -1), ("bob", 1)] {
            let owner = well_known_name(account).as_u64();
            state
                .put_resource_limits(&ResourceLimitsRow {
                    owner,
                    net_weight: weight,
                    cpu_weight: weight,
                    ram_bytes: -1,
                })
                .unwrap();
            state
                .put_resource_usage(&ResourceUsageRow {
                    owner,
                    net_usage: Default::default(),
                    cpu_usage: Default::default(),
                    ram_usage: 0,
                })
                .unwrap();
        }
        state
    }

    #[test]
    fn hard_fail_checks_updated_account_window_and_bills_the_block_once() {
        let mut state = hard_fail_state();
        let alice = well_known_name("alice");
        let bob = well_known_name("bob");
        let accounts = &[alice, bob];
        // Bob can spend 10 us in three slots. His first 1 us charge rounds up
        // to 333334 in value_ex. The post-charge check still permits 9 more.
        add_transaction_resource_usage(&mut state, accounts, 1, 0, 10, 5).unwrap();
        assert_eq!(
            compute_account_cpu_limit(&state, bob, 10, 5).unwrap(),
            Some(8)
        );
        add_transaction_resource_usage(&mut state, accounts, 9, 0, 10, 5).unwrap();
        let before = state.get_resource_limits_state().unwrap().unwrap();
        assert_eq!(before.pending_cpu_usage, 13);
        let err = add_transaction_resource_usage(&mut state, accounts, 1, 0, 10, 5).unwrap_err();
        assert!(err.to_string().contains("account bob CPU"));
        assert_eq!(state.get_resource_limits_state().unwrap(), Some(before));
        for account in accounts {
            let usage = state.get_resource_usage(account.as_u64()).unwrap().unwrap();
            assert_eq!(usage.cpu_usage.consumed, 10);
        }
        // One slot of decay leaves 6 us charged in the window.
        add_transaction_resource_usage(&mut state, accounts, 4, 0, 11, 6).unwrap();
    }

    #[test]
    fn hard_fail_applies_pending_weights_even_with_zero_net_charge() {
        let mut state = hard_fail_state();
        let alice = well_known_name("alice");
        add_transaction_resource_usage(&mut state, &[alice], 1, 1, 10, 5).unwrap();
        let before = state.get_resource_usage(alice.as_u64()).unwrap();
        let limits = state.get_resource_limits(alice.as_u64()).unwrap().unwrap();
        for (resource, cpu_weight, net_weight) in [("CPU", 0, -1), ("NET", -1, 0)] {
            let pending = ResourceLimitsRow {
                cpu_weight,
                net_weight,
                ..limits
            };
            let err = add_transaction_resource_usage_with_limits(
                &mut state,
                &[alice],
                1,
                0,
                10,
                5,
                |_, _| Ok(Some(pending)),
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("account alice {resource}"))
            );
            assert_eq!(state.get_resource_usage(alice.as_u64()).unwrap(), before);
        }
    }

    #[test]
    fn hard_fail_enforces_remaining_block_cpu_even_for_unlimited_payers() {
        let mut state = hard_fail_state();
        let alice = well_known_name("alice");
        let before = state.get_resource_limits_state().unwrap();
        let err = add_transaction_resource_usage(&mut state, &[alice], 18, 0, 10, 5).unwrap_err();
        assert!(err.to_string().contains("block CPU"));
        assert_eq!(state.get_resource_limits_state().unwrap(), before);
        let usage = state.get_resource_usage(alice.as_u64()).unwrap().unwrap();
        assert_eq!(usage.cpu_usage, UsageAccumulator::default());
        add_transaction_resource_usage(&mut state, &[alice], 17, 0, 10, 5).unwrap();
        assert_eq!(
            state
                .get_resource_limits_state()
                .unwrap()
                .unwrap()
                .pending_cpu_usage,
            20
        );
    }

    #[test]
    fn blockchain_parameters_v0_roundtrip() {
        let mut cfg = ChainConfig {
            max_block_net_usage: 1_048_576,
            target_block_net_usage_pct: 1_000,
            max_transaction_net_usage: 524_288,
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
        };
        let bytes = encode_blockchain_parameters_v0(&cfg).unwrap();
        assert_eq!(bytes.len(), 68);
        let mut decoded = ChainConfig {
            max_action_return_value_size: 999,
            ..Default::default()
        };
        apply_blockchain_parameters_v0(&mut decoded, &bytes, 1).unwrap();
        cfg.max_action_return_value_size = 999;
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn fork12_referenced_accounts_and_objective_cpu_net_limits() {
        use antelope_primitives::VarUint32;
        use antelope_state::types::AccountRow;

        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let alice = well_known_name("alice");
        let active = well_known_name("active");

        state
            .put_account(&AccountRow {
                name: alice.as_u64(),
                creation_date: 0,
                abi: vec![],
            })
            .unwrap();
        state
            .put_permission(&PermissionRow {
                parent: 0,
                owner: alice.as_u64(),
                name: active.as_u64(),
                last_updated: 0,
                last_used: 0,
                auth: chain_authority_to_state(&Authority {
                    threshold: 1,
                    keys: vec![],
                    accounts: vec![],
                    waits: vec![],
                }),
            })
            .unwrap();

        // Zero-auth non-read-only tx MUST be rejected (`tx_no_auths`).
        let no_auth_trx = Transaction {
            header: TransactionHeader {
                expiration: 1000,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: vec![Action {
                account: alice,
                name: well_known_name("ping"),
                authorization: vec![],
                data: vec![],
            }],
            transaction_extensions: vec![],
        };
        assert!(validate_referenced_accounts(&state, &no_auth_trx, false, 1).is_err());
        validate_referenced_accounts(&state, &no_auth_trx, true, 1)
            .expect("read-only zero-auth tx is valid");

        // Objective CPU & NET limits enforcement.
        state
            .put_resource_limits_config(&ResourceLimitsConfigRow {
                cpu_limit_parameters: ElasticLimitParameters {
                    target: 20_000,
                    max: 200_000,
                    periods: 60,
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
                    periods: 60,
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
                account_cpu_usage_average_window: 100,
                account_net_usage_average_window: 100,
            })
            .unwrap();
        state
            .put_resource_limits_state(&ResourceLimitsStateRow {
                average_block_net_usage: UsageAccumulator::default(),
                average_block_cpu_usage: UsageAccumulator::default(),
                pending_net_usage: 0,
                pending_cpu_usage: 0,
                total_net_weight: 1_000_000,
                total_cpu_weight: 1_000_000,
                total_ram_bytes: 0,
                virtual_net_limit: 1_000_000,
                virtual_cpu_limit: 200_000,
            })
            .unwrap();
        // Alice has tiny share (weight=1 out of 1_000_000):
        // max_net = (100 * 1_000_000 * 1) / 1_000_000 = 100 bytes;
        // max_cpu = (100 * 200_000 * 1) / 1_000_000 = 20 us.
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: alice.as_u64(),
                net_weight: 1,
                cpu_weight: 1,
                ram_bytes: -1,
            })
            .unwrap();
        state
            .put_resource_usage(&ResourceUsageRow {
                owner: alice.as_u64(),
                net_usage: UsageAccumulator::default(),
                cpu_usage: UsageAccumulator::default(),
                ram_usage: 0,
            })
            .unwrap();

        assert_eq!(
            compute_account_net_limit(&state, alice, 10, 1).unwrap(),
            Some(100)
        );
        assert_eq!(
            compute_account_cpu_limit(&state, alice, 10, 1).unwrap(),
            Some(20)
        );

        let cfg = ChainConfig {
            max_block_net_usage: 1_048_576,
            max_transaction_net_usage: 524_288,
            max_block_cpu_usage: 200_000,
            max_transaction_cpu_usage: 150_000,
            min_transaction_cpu_usage: 100,
            ..Default::default()
        };
        // Exceeds account NET limit (104 > 100) -> rejected.
        assert!(
            validate_transaction_cpu_net_limits(
                &state,
                &cfg,
                &no_auth_trx,
                &[alice],
                0,
                false,
                104,
                10,
                1
            )
            .is_err()
        );
        // Below min_transaction_cpu_usage (50 < 100) -> rejected when check_min_cpu=true.
        assert!(
            validate_transaction_cpu_net_limits(
                &state,
                &cfg,
                &no_auth_trx,
                &[alice],
                50,
                true,
                64,
                10,
                1
            )
            .is_err()
        );
        // Exceeds account CPU limit (100 > 20) -> rejected.
        assert!(
            validate_transaction_cpu_net_limits(
                &state,
                &cfg,
                &no_auth_trx,
                &[alice],
                100,
                true,
                64,
                10,
                1
            )
            .is_err()
        );
        // Raise alice's CPU weight to 10 -> max_cpu = 200 us -> 100 us passes, trx header cap still enforced.
        state
            .put_resource_limits(&ResourceLimitsRow {
                owner: alice.as_u64(),
                net_weight: 1,
                cpu_weight: 10,
                ram_bytes: -1,
            })
            .unwrap();
        validate_transaction_cpu_net_limits(
            &state,
            &cfg,
            &no_auth_trx,
            &[alice],
            100,
            true,
            96,
            10,
            1,
        )
        .expect("within objective CPU/NET limits must pass");
    }

    #[test]
    fn webauthn_chain_authority_billable_size_matches_spring_shared_string() {
        let p256_point: [u8; 33] = [
            0x03, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63,
            0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39,
            0x45, 0xd8, 0x98, 0xc2, 0x96,
        ];

        // 1. Exact Vaulta mainnet wilybench.gm key: rpid = "vaulta.anchorwallet.io" (22 bytes).
        let wa_key = WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data: p256_point,
            user_verification_type: 1,
            rpid: b"vaulta.anchorwallet.io".to_vec(),
        });
        assert_eq!(wa_key.fc_encoded_len(), 58);
        assert_eq!(shared_public_key_billable_len(&wa_key), 59);

        let wa_auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: wa_key,
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };
        assert_eq!(chain_authority_billable_size(&wa_auth), 75);
        assert_eq!(chain_permission_billable_size(&wa_auth), 288 + 75);
        assert_eq!(chain_newaccount_ram_delta(&wa_auth, &wa_auth), 2774);
        assert_eq!(
            chain_authority_billable_size(&wa_auth),
            antelope_state::authority_billable_size(&chain_authority_to_state(&wa_auth))
        );

        // 2. Boundary: rpid.len() == 92 => inner_len = 127 => varuint32(127) = 1.
        let wa_127 = WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data: p256_point,
            user_verification_type: 1,
            rpid: vec![b'a'; 92],
        });
        assert_eq!(wa_127.fc_encoded_len(), 128);
        assert_eq!(shared_public_key_billable_len(&wa_127), 1 + 1 + 127);
        let auth_127 = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: wa_127,
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };
        assert_eq!(chain_authority_billable_size(&auth_127), 16 + 129);
        assert_eq!(
            chain_authority_billable_size(&auth_127),
            antelope_state::authority_billable_size(&chain_authority_to_state(&auth_127))
        );

        // 3. Boundary: rpid.len() == 93 => inner_len = 128 => varuint32(128) = 2.
        let wa_128 = WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
            key_data: p256_point,
            user_verification_type: 1,
            rpid: vec![b'a'; 93],
        });
        assert_eq!(wa_128.fc_encoded_len(), 129);
        assert_eq!(shared_public_key_billable_len(&wa_128), 1 + 2 + 128);
        let auth_128 = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: wa_128,
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };
        assert_eq!(chain_authority_billable_size(&auth_128), 16 + 131);
        assert_eq!(
            chain_authority_billable_size(&auth_128),
            antelope_state::authority_billable_size(&chain_authority_to_state(&auth_128))
        );

        // 4. K1 and R1 remain unchanged (34 bytes key + 16 = 50 bytes per key_weight).
        let k1 = WirePublicKey::K1([0x02; 33]);
        let r1 = WirePublicKey::R1(p256_point);
        assert_eq!(shared_public_key_billable_len(&k1), 34);
        assert_eq!(shared_public_key_billable_len(&r1), 34);
        let k1_auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight { key: k1, weight: 1 }],
            accounts: vec![],
            waits: vec![],
        };
        let r1_auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight { key: r1, weight: 1 }],
            accounts: vec![],
            waits: vec![],
        };
        assert_eq!(chain_authority_billable_size(&k1_auth), 50);
        assert_eq!(chain_authority_billable_size(&r1_auth), 50);
    }
}

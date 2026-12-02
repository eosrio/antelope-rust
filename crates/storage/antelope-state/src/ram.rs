//! Exact Spring (`e6a99f68b`) RAM billing constants and signed per-account RAM delta
//! calculators (`config.hpp:113-158`, `contract_table_objects.hpp:242-285`,
//! `authority.hpp:161-302`, `permission_object.hpp:112-117`,
//! `permission_link_object.hpp:68-73`, `generated_transaction_object.hpp:107-112`,
//! `apply_context.cpp:670-921`, `eosio_contract.cpp:117-447`).

use hyperion_snapshot::BinWriter;
use hyperion_snapshot::types::{Authority, PublicKey};
use serde::{Deserialize, Serialize};

/// Spring `config::billable_alignment = 16` (`config.hpp:152`).
pub const BILLABLE_ALIGNMENT: u64 = 16;

/// Spring `config::fixed_overhead_shared_vector_ram_bytes = 16` (`config.hpp:113`).
pub const FIXED_OVERHEAD_SHARED_VECTOR_RAM_BYTES: u64 = 16;

/// Spring `config::overhead_per_row_per_index_ram_bytes = 32` (`config.hpp:114`).
pub const OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES: u64 = 32;

/// Spring `config::overhead_per_account_ram_bytes = 2048` (`config.hpp:115`).
pub const OVERHEAD_PER_ACCOUNT_RAM_BYTES: u64 = 2 * 1024;

/// Spring `config::setcode_ram_bytes_multiplier = 10` (`config.hpp:116`).
pub const SETCODE_RAM_BYTES_MULTIPLIER: u64 = 10;

/// Computes `((value + 15) / 16) * 16`, mirroring `config::billable_size_v<T>` (`config.hpp:158`).
#[inline]
#[must_use]
pub const fn align_billable_size(raw_value: u64) -> u64 {
    raw_value.div_ceil(BILLABLE_ALIGNMENT) * BILLABLE_ALIGNMENT
}

/// `billable_size_v<table_id_object> = align(44 + 2 * 32) = 112`.
pub const BILLABLE_SIZE_TABLE_ID: u64 =
    align_billable_size(44 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 2);

/// `billable_size_v<key_value_object> = align(32 + 8 + 4 + 2 * 32) = 112`.
pub const BILLABLE_SIZE_KEY_VALUE: u64 =
    align_billable_size(32 + 8 + 4 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 2);

/// `billable_size_v<index64_object> = align(24 + 8 + 3 * 32) = 128`.
pub const BILLABLE_SIZE_INDEX64: u64 =
    align_billable_size(24 + 8 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 3);

/// `billable_size_v<index128_object> = align(24 + 16 + 3 * 32) = 144`.
pub const BILLABLE_SIZE_INDEX128: u64 =
    align_billable_size(24 + 16 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 3);

/// `billable_size_v<index256_object> = align(24 + 32 + 3 * 32) = 160`.
pub const BILLABLE_SIZE_INDEX256: u64 =
    align_billable_size(24 + 32 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 3);

/// `billable_size_v<index_double_object> = align(24 + 8 + 3 * 32) = 128`.
pub const BILLABLE_SIZE_INDEX_DOUBLE: u64 =
    align_billable_size(24 + 8 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 3);

/// `billable_size_v<index_long_double_object> = align(24 + 16 + 3 * 32) = 144`.
pub const BILLABLE_SIZE_INDEX_LONG_DOUBLE: u64 =
    align_billable_size(24 + 16 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 3);

/// `billable_size_v<generated_transaction_object> = align(96 + 4 + 5 * 32) = 272`.
pub const BILLABLE_SIZE_GENERATED_TRANSACTION: u64 =
    align_billable_size(96 + 4 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 5);

/// `billable_size_v<permission_link_object> = align(40 + 3 * 32) = 144`.
pub const BILLABLE_SIZE_PERMISSION_LINK: u64 =
    align_billable_size(40 + OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES * 3);

/// `billable_size_v<permission_level_weight> = align(24) = 32`.
pub const BILLABLE_SIZE_PERMISSION_LEVEL_WEIGHT: u64 = align_billable_size(24);

/// `billable_size_v<key_weight> = align(8) = 16`.
pub const BILLABLE_SIZE_KEY_WEIGHT: u64 = align_billable_size(8);

/// `billable_size_v<wait_weight> = align(16) = 16`.
pub const BILLABLE_SIZE_WAIT_WEIGHT: u64 = align_billable_size(16);

/// `billable_size_v<shared_authority> = align(3 * 16 + 4) = 64`.
pub const BILLABLE_SIZE_SHARED_AUTHORITY: u64 =
    align_billable_size(3 * FIXED_OVERHEAD_SHARED_VECTOR_RAM_BYTES + 4);

/// `billable_size_v<permission_object> = align((64 + 64) + 5 * 32) = 288`.
pub const BILLABLE_SIZE_PERMISSION: u64 = align_billable_size(
    (BILLABLE_SIZE_SHARED_AUTHORITY + 64) + 5 * OVERHEAD_PER_ROW_PER_INDEX_RAM_BYTES,
);

/// Secondary index family identifier for RAM billing and table operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SecondaryIndexKind {
    /// `index64_object` (`128` B).
    I64,
    /// `index128_object` (`144` B).
    I128,
    /// `index256_object` (`160` B).
    I256,
    /// `index_double_object` (`128` B).
    Double,
    /// `index_long_double_object` (`144` B).
    LongDouble,
}

impl SecondaryIndexKind {
    /// Returns the exact Spring `billable_size_v<ObjectType>` in bytes.
    #[inline]
    #[must_use]
    pub const fn billable_size(self) -> u64 {
        match self {
            Self::I64 => BILLABLE_SIZE_INDEX64,
            Self::I128 => BILLABLE_SIZE_INDEX128,
            Self::I256 => BILLABLE_SIZE_INDEX256,
            Self::Double => BILLABLE_SIZE_INDEX_DOUBLE,
            Self::LongDouble => BILLABLE_SIZE_INDEX_LONG_DOUBLE,
        }
    }
}

/// Signed RAM byte delta attributed to a single account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RamDelta {
    /// Raw Antelope `name` (`u64`) of the billed or refunded account.
    pub account: u64,
    /// Signed byte delta (`+` charges RAM, `-` refunds RAM).
    pub delta: i64,
}

/// Ordered list of per-account signed RAM deltas emitted by a state mutation.
///
/// Mirrors Spring's `apply_context::update_db_usage` / `add_ram_usage` call sequence so
/// callers can both inspect individual RAM events (e.g., refund old payer then charge
/// new payer) and coalesce net per-account deltas for action traces (`account_ram_deltas`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RamDeltaList {
    entries: Vec<RamDelta>,
}

impl RamDeltaList {
    /// Creates an empty RAM delta list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Appends a non-zero signed RAM delta event.
    pub fn push(&mut self, account: u64, delta: i64) {
        if delta != 0 {
            self.entries.push(RamDelta { account, delta });
        }
    }

    /// Appends all events from `other`.
    pub fn extend_from(&mut self, other: &Self) {
        self.entries.extend_from_slice(&other.entries);
    }

    /// Returns the raw ordered delta events as emitted.
    #[must_use]
    pub fn as_slice(&self) -> &[RamDelta] {
        &self.entries
    }

    /// Returns `true` if no RAM deltas were recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the coalesced net delta for `account` across all recorded events.
    #[must_use]
    pub fn net_for(&self, account: u64) -> i64 {
        self.entries
            .iter()
            .filter(|e| e.account == account)
            .fold(0i64, |acc, e| acc.saturating_add(e.delta))
    }

    /// Returns coalesced `(account, net_delta)` pairs sorted ascending by `account`
    /// (matching Spring's `flat_set<account_delta>` in `action_trace::account_ram_deltas`).
    ///
    /// Note: Spring keeps zero-sum accounts that were touched during an action in
    /// `action_trace::account_ram_deltas` (because `emplace` inserts and `+=` updates in place).
    #[must_use]
    pub fn coalesced_sorted(&self) -> Vec<RamDelta> {
        let mut out: Vec<RamDelta> = Vec::with_capacity(self.entries.len());
        for entry in &self.entries {
            match out.binary_search_by_key(&entry.account, |d| d.account) {
                Ok(idx) => out[idx].delta = out[idx].delta.saturating_add(entry.delta),
                Err(idx) => out.insert(idx, *entry),
            }
        }
        out
    }
}

/// Computes `fc::raw::pack_size(public_key)` matching Spring's `shared_authority::get_billable_size()`.
#[must_use]
pub fn public_key_pack_size(key: &PublicKey) -> u64 {
    let mut w = BinWriter::new();
    key.encode(&mut w);
    w.as_slice().len() as u64
}

/// Computes exact `shared_authority::get_billable_size()` (`authority.hpp:274-284`).
#[must_use]
pub fn authority_billable_size(auth: &Authority) -> u64 {
    let accounts_size = (auth.accounts.len() as u64) * BILLABLE_SIZE_PERMISSION_LEVEL_WEIGHT;
    let waits_size = (auth.waits.len() as u64) * BILLABLE_SIZE_WAIT_WEIGHT;
    let mut keys_size = 0u64;
    for kw in &auth.keys {
        keys_size += BILLABLE_SIZE_KEY_WEIGHT;
        keys_size += public_key_pack_size(&kw.key);
    }
    accounts_size + waits_size + keys_size
}

/// Computes total billable RAM for a `permission_object` (`288 + auth.get_billable_size()`).
#[must_use]
pub fn permission_billable_size(auth: &Authority) -> u64 {
    BILLABLE_SIZE_PERMISSION + authority_billable_size(auth)
}

/// Computes exact `eosio::newaccount` RAM charge (`eosio_contract.cpp:117-120`).
#[must_use]
pub fn newaccount_ram_delta(owner_auth: &Authority, active_auth: &Authority) -> i64 {
    let total = OVERHEAD_PER_ACCOUNT_RAM_BYTES
        + 2 * BILLABLE_SIZE_PERMISSION
        + authority_billable_size(owner_auth)
        + authority_billable_size(active_auth);
    total as i64
}

/// Computes exact `eosio::setcode` RAM delta (`eosio_contract.cpp:154-211`).
#[must_use]
pub fn setcode_ram_delta(old_code_len: usize, new_code_len: usize) -> i64 {
    let old_size = (old_code_len as i64) * (SETCODE_RAM_BYTES_MULTIPLIER as i64);
    let new_size = (new_code_len as i64) * (SETCODE_RAM_BYTES_MULTIPLIER as i64);
    new_size - old_size
}

/// Computes exact `eosio::setabi` RAM delta (`eosio_contract.cpp:250`).
#[must_use]
pub fn setabi_ram_delta(old_abi_len: usize, new_abi_len: usize) -> i64 {
    (new_abi_len as i64) - (old_abi_len as i64)
}

/// Computes exact RAM deltas for `db_store_i64` (`apply_context.cpp:685,807-819`).
#[must_use]
pub fn kv_store_deltas(payer: u64, value_len: usize, table_created: bool) -> RamDeltaList {
    let mut deltas = RamDeltaList::new();
    if table_created {
        deltas.push(payer, BILLABLE_SIZE_TABLE_ID as i64);
    }
    deltas.push(payer, (BILLABLE_SIZE_KEY_VALUE + value_len as u64) as i64);
    deltas
}

/// Computes exact RAM deltas for `db_update_i64` (`apply_context.cpp:838-874`).
#[must_use]
pub fn kv_update_deltas(
    old_payer: u64,
    old_len: usize,
    new_payer: u64,
    new_len: usize,
) -> RamDeltaList {
    let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
    let old_size = (old_len as i64) + (BILLABLE_SIZE_KEY_VALUE as i64);
    let new_size = (new_len as i64) + (BILLABLE_SIZE_KEY_VALUE as i64);

    let mut deltas = RamDeltaList::new();
    if old_payer != effective_payer {
        deltas.push(old_payer, -old_size);
        deltas.push(effective_payer, new_size);
    } else if old_size != new_size {
        deltas.push(old_payer, new_size - old_size);
    }
    deltas
}

/// Computes exact RAM deltas for `db_remove_i64` (`apply_context.cpp:905-918`).
#[must_use]
pub fn kv_remove_deltas(
    row_payer: u64,
    value_len: usize,
    removed_table_payer: Option<u64>,
) -> RamDeltaList {
    let mut deltas = RamDeltaList::new();
    deltas.push(
        row_payer,
        -((BILLABLE_SIZE_KEY_VALUE + value_len as u64) as i64),
    );
    if let Some(tp) = removed_table_payer {
        deltas.push(tp, -(BILLABLE_SIZE_TABLE_ID as i64));
    }
    deltas
}

/// Computes exact RAM deltas for secondary index `store` (`apply_context.hpp:187-210`).
#[must_use]
pub fn secondary_store_deltas(
    kind: SecondaryIndexKind,
    payer: u64,
    table_created: bool,
) -> RamDeltaList {
    let mut deltas = RamDeltaList::new();
    if table_created {
        deltas.push(payer, BILLABLE_SIZE_TABLE_ID as i64);
    }
    deltas.push(payer, kind.billable_size() as i64);
    deltas
}

/// Computes exact RAM deltas for secondary index `update` (`apply_context.hpp:258-283`).
#[must_use]
pub fn secondary_update_deltas(
    kind: SecondaryIndexKind,
    old_payer: u64,
    new_payer: u64,
) -> RamDeltaList {
    let effective_payer = if new_payer == 0 { old_payer } else { new_payer };
    let mut deltas = RamDeltaList::new();
    if old_payer != effective_payer {
        let size = kind.billable_size() as i64;
        deltas.push(old_payer, -size);
        deltas.push(effective_payer, size);
    }
    deltas
}

/// Computes exact RAM deltas for secondary index `remove` (`apply_context.hpp:233-244`).
#[must_use]
pub fn secondary_remove_deltas(
    kind: SecondaryIndexKind,
    row_payer: u64,
    removed_table_payer: Option<u64>,
) -> RamDeltaList {
    let mut deltas = RamDeltaList::new();
    deltas.push(row_payer, -(kind.billable_size() as i64));
    if let Some(tp) = removed_table_payer {
        deltas.push(tp, -(BILLABLE_SIZE_TABLE_ID as i64));
    }
    deltas
}

/// Computes exact RAM charge for a `generated_transaction_object` (`apply_context.cpp:622`).
#[must_use]
pub const fn generated_trx_billable_size(packed_trx_len: usize) -> u64 {
    BILLABLE_SIZE_GENERATED_TRANSACTION + packed_trx_len as u64
}

#[cfg(test)]
mod tests {
    use hyperion_snapshot::types::{KeyWeight, PermissionLevel, PermissionLevelWeight, WaitWeight};

    use super::*;

    #[test]
    fn all_billable_size_constants_match_spring_e6a99f68b() {
        assert_eq!(BILLABLE_SIZE_TABLE_ID, 112);
        assert_eq!(BILLABLE_SIZE_KEY_VALUE, 112);
        assert_eq!(BILLABLE_SIZE_INDEX64, 128);
        assert_eq!(BILLABLE_SIZE_INDEX128, 144);
        assert_eq!(BILLABLE_SIZE_INDEX256, 160);
        assert_eq!(BILLABLE_SIZE_INDEX_DOUBLE, 128);
        assert_eq!(BILLABLE_SIZE_INDEX_LONG_DOUBLE, 144);
        assert_eq!(BILLABLE_SIZE_GENERATED_TRANSACTION, 272);
        assert_eq!(BILLABLE_SIZE_PERMISSION_LINK, 144);
        assert_eq!(BILLABLE_SIZE_PERMISSION_LEVEL_WEIGHT, 32);
        assert_eq!(BILLABLE_SIZE_KEY_WEIGHT, 16);
        assert_eq!(BILLABLE_SIZE_WAIT_WEIGHT, 16);
        assert_eq!(BILLABLE_SIZE_SHARED_AUTHORITY, 64);
        assert_eq!(BILLABLE_SIZE_PERMISSION, 288);
    }

    #[test]
    fn authority_and_newaccount_billable_sizes_match_spring() {
        let auth = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: PublicKey::K1([2u8; 33]),
                weight: 1,
            }],
            accounts: vec![PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: 1,
                    permission: 2,
                },
                weight: 1,
            }],
            waits: vec![WaitWeight {
                wait_sec: 10,
                weight: 1,
            }],
        };
        // keys: 16 + (1 + 33) = 50; accounts: 32; waits: 16 => 98
        assert_eq!(authority_billable_size(&auth), 98);
        assert_eq!(permission_billable_size(&auth), 288 + 98);

        let simple = Authority {
            threshold: 1,
            keys: vec![KeyWeight {
                key: PublicKey::K1([2u8; 33]),
                weight: 1,
            }],
            accounts: vec![],
            waits: vec![],
        };
        // Standard newaccount with 1 K1 key on owner & active: 2048 + 2*288 + 2*50 = 2724
        assert_eq!(newaccount_ram_delta(&simple, &simple), 2724);
    }

    #[test]
    fn kv_payer_change_refunds_old_and_charges_new() {
        let d = kv_update_deltas(100, 16, 200, 32);
        assert_eq!(
            d.as_slice(),
            &[
                RamDelta {
                    account: 100,
                    delta: -(112 + 16),
                },
                RamDelta {
                    account: 200,
                    delta: 112 + 32,
                },
            ]
        );
        // Same payer with size change
        let d2 = kv_update_deltas(100, 16, 0, 40);
        assert_eq!(
            d2.as_slice(),
            &[RamDelta {
                account: 100,
                delta: 24,
            }]
        );
    }
}

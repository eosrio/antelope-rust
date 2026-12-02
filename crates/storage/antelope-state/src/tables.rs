//! Complete inventory of all 25 Spring chainbase multi-index tables, their
//! SHiP delta coverage (`create_deltas.cpp` / `serialization.hpp`),
//! 16-byte-aligned `billable_size_v` RAM constants, and physical [`StorageSlot`] layout.

use serde::{Deserialize, Serialize};

/// Classification of how Spring's State History Plugin (`pack_deltas()`)
/// covers a given chainbase table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShipCoverage {
    /// All consensus-relevant domain fields are emitted in `table_delta`
    /// (modulo internal chainbase `id`/`t_id` and `index256` half-reversal).
    Full,
    /// Table is emitted in `table_delta`, but one or more consensus-relevant
    /// fields or modification events are filtered/omitted by `create_deltas.cpp`.
    Partial,
    /// Table is completely omitted from SHiP `table_delta` output.
    Omitted,
}

/// Spring index-set registration group (`controller.cpp:55-77`,
/// `authorization_manager.cpp:18-22`, `resource_limits.cpp:13-18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndexSet {
    /// Registered in `controller_index_set` (12 tables).
    Controller,
    /// Registered in `contract_database_index_set` (6 tables).
    ContractDatabase,
    /// Registered in `authorization_index_set` (3 tables).
    Authorization,
    /// Registered in `resource_index_set` (4 tables).
    Resource,
}

/// Exhaustive catalog of all 25 chainbase multi-index tables registered by
/// Spring (`controller_impl::add_indices()`, `controller.cpp:2172-2178`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ChainbaseTable {
    // --- controller_index_set (12) ---
    /// `account_object` (`account_object.hpp:15-31`).
    Account,
    /// `account_metadata_object` (`account_object.hpp:47-72`).
    AccountMetadata,
    /// `account_ram_correction_object` (`account_object.hpp:83-90`).
    AccountRamCorrection,
    /// `global_property_object` (`global_property_object.hpp:82-93`).
    GlobalProperty,
    /// `protocol_state_object` (`protocol_state_object.hpp:44-49`).
    ProtocolState,
    /// `dynamic_global_property_object` (`global_property_object.hpp:167-173`).
    DynamicGlobalProperty,
    /// `block_summary_object` (`block_summary_object.hpp:16-22`).
    BlockSummary,
    /// `transaction_object` (`transaction_object.hpp:20-27`).
    Transaction,
    /// `generated_transaction_object` (`generated_transaction_object.hpp:22-35`).
    GeneratedTransaction,
    /// `table_id_object` (`contract_table_objects.hpp:17-26`).
    TableId,
    /// `code_object` (`code_object.hpp:9-19`).
    Code,
    /// `database_header_object` (`database_header_object.hpp:16-44`, local non-consensus schema).
    DatabaseHeader,

    // --- contract_database_index_set (6) ---
    /// `key_value_object` (`contract_table_objects.hpp:37-46`).
    KeyValue,
    /// `index64_object` (`contract_table_objects.hpp:85-106`).
    Index64,
    /// `index128_object` (`contract_table_objects.hpp:85-106`).
    Index128,
    /// `index256_object` (`contract_table_objects.hpp:85-106`).
    Index256,
    /// `index_double_object` (`contract_table_objects.hpp:85-106,131-136`).
    IndexDouble,
    /// `index_long_double_object` (`contract_table_objects.hpp:85-106,138-143`).
    IndexLongDouble,

    // --- authorization_index_set (3) ---
    /// `permission_object` (`permission_object.hpp:25-35`).
    Permission,
    /// `permission_usage_object` (`permission_object.hpp:9-14`).
    PermissionUsage,
    /// `permission_link_object` (`permission_link_object.hpp:13-22`).
    PermissionLink,

    // --- resource_index_set (4) ---
    /// `resource_limits_object` (`resource_limits_private.hpp:197-209`).
    ResourceLimits,
    /// `resource_usage_object` (`resource_limits_private.hpp:233-242`).
    ResourceUsage,
    /// `resource_limits_state_object` (`resource_limits_private.hpp:272-318`).
    ResourceLimitsState,
    /// `resource_limits_config_object` (`resource_limits_private.hpp:254-269`).
    ResourceLimitsConfig,
}

impl ChainbaseTable {
    /// All 25 Spring chainbase tables in index-set registration order.
    pub const ALL: [Self; 25] = [
        Self::Account,
        Self::AccountMetadata,
        Self::AccountRamCorrection,
        Self::GlobalProperty,
        Self::ProtocolState,
        Self::DynamicGlobalProperty,
        Self::BlockSummary,
        Self::Transaction,
        Self::GeneratedTransaction,
        Self::TableId,
        Self::Code,
        Self::DatabaseHeader,
        Self::KeyValue,
        Self::Index64,
        Self::Index128,
        Self::Index256,
        Self::IndexDouble,
        Self::IndexLongDouble,
        Self::Permission,
        Self::PermissionUsage,
        Self::PermissionLink,
        Self::ResourceLimits,
        Self::ResourceUsage,
        Self::ResourceLimitsState,
        Self::ResourceLimitsConfig,
    ];

    /// Returns the Spring index-set group registering this table.
    #[must_use]
    pub const fn index_set(self) -> IndexSet {
        match self {
            Self::Account
            | Self::AccountMetadata
            | Self::AccountRamCorrection
            | Self::GlobalProperty
            | Self::ProtocolState
            | Self::DynamicGlobalProperty
            | Self::BlockSummary
            | Self::Transaction
            | Self::GeneratedTransaction
            | Self::TableId
            | Self::Code
            | Self::DatabaseHeader => IndexSet::Controller,
            Self::KeyValue
            | Self::Index64
            | Self::Index128
            | Self::Index256
            | Self::IndexDouble
            | Self::IndexLongDouble => IndexSet::ContractDatabase,
            Self::Permission | Self::PermissionUsage | Self::PermissionLink => {
                IndexSet::Authorization
            }
            Self::ResourceLimits
            | Self::ResourceUsage
            | Self::ResourceLimitsState
            | Self::ResourceLimitsConfig => IndexSet::Resource,
        }
    }

    /// Returns exact SHiP `table_delta` coverage audited against
    /// `libraries/state_history/create_deltas.cpp:147-185` and `serialization.hpp`.
    #[must_use]
    pub const fn emitted_by_ship(self) -> ShipCoverage {
        match self {
            // 11 domain-complete SHiP tables (modulo internal chainbase id/t_id & index256 reversal)
            Self::Account
            | Self::GlobalProperty
            | Self::KeyValue
            | Self::Index64
            | Self::Index128
            | Self::Index256
            | Self::IndexDouble
            | Self::IndexLongDouble
            | Self::PermissionLink
            | Self::ResourceUsage
            | Self::ResourceLimitsConfig => ShipCoverage::Full,

            // 8 partially emitted / filtered SHiP tables
            Self::AccountMetadata
            | Self::Code
            | Self::ProtocolState
            | Self::GeneratedTransaction
            | Self::TableId
            | Self::Permission
            | Self::ResourceLimits
            | Self::ResourceLimitsState => ShipCoverage::Partial,

            // 6 tables completely omitted from SHiP table_delta
            Self::AccountRamCorrection
            | Self::DynamicGlobalProperty
            | Self::BlockSummary
            | Self::Transaction
            | Self::DatabaseHeader
            | Self::PermissionUsage => ShipCoverage::Omitted,
        }
    }

    /// Returns the SHiP `table_delta` name when emitted, or `None` when omitted.
    #[must_use]
    pub const fn ship_table_name(self) -> Option<&'static str> {
        match self {
            Self::Account => Some("account"),
            Self::AccountMetadata => Some("account_metadata"),
            Self::Code => Some("code"),
            Self::GlobalProperty => Some("global_property"),
            Self::ProtocolState => Some("protocol_state"),
            Self::GeneratedTransaction => Some("generated_transaction"),
            Self::TableId => Some("contract_table"),
            Self::KeyValue => Some("contract_row"),
            Self::Index64 => Some("contract_index64"),
            Self::Index128 => Some("contract_index128"),
            Self::Index256 => Some("contract_index256"),
            Self::IndexDouble => Some("contract_index_double"),
            Self::IndexLongDouble => Some("contract_index_long_double"),
            Self::Permission => Some("permission"),
            Self::PermissionLink => Some("permission_link"),
            Self::ResourceLimits => Some("resource_limits"),
            Self::ResourceUsage => Some("resource_usage"),
            Self::ResourceLimitsState => Some("resource_limits_state"),
            Self::ResourceLimitsConfig => Some("resource_limits_config"),
            Self::AccountRamCorrection
            | Self::DynamicGlobalProperty
            | Self::BlockSummary
            | Self::Transaction
            | Self::DatabaseHeader
            | Self::PermissionUsage => None,
        }
    }

    /// Returns `true` if this table participates in consensus state (all 25 except `DatabaseHeader`).
    #[must_use]
    pub const fn is_consensus_relevant(self) -> bool {
        !matches!(self, Self::DatabaseHeader)
    }

    /// Returns `true` if this table is represented in a Spring v8 portable snapshot
    /// (note: `PermissionUsage` is inlined into the `permission_object` section).
    #[must_use]
    pub const fn in_v8_snapshot(self) -> bool {
        self.is_consensus_relevant()
    }

    /// Returns the fixed 16-byte-aligned `billable_size_v<T>` base RAM overhead in bytes
    /// for RAM-billed chainbase objects (`config.hpp:152-158`), excluding variable payloads
    /// such as `key_value_object::value`, `generated_transaction_object::packed_trx`, or
    /// `permission_object::auth.get_billable_size()`.
    #[must_use]
    pub const fn base_billable_size_bytes(self) -> Option<u64> {
        match self {
            Self::TableId | Self::KeyValue => Some(112),
            Self::Index64 | Self::IndexDouble => Some(128),
            Self::Index128 | Self::IndexLongDouble | Self::PermissionLink => Some(144),
            Self::Index256 => Some(160),
            Self::GeneratedTransaction => Some(272),
            Self::Permission => Some(288),
            _ => None,
        }
    }
}

/// Physical B+tree storage slots backing all 25 [`ChainbaseTable`]s, non-chainbase
/// `block_state`, fork snapshot metadata, and all 7 consensus secondary/auxiliary indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum StorageSlot {
    // --- 25 Chainbase tables (0..=24, exact 1:1 with ChainbaseTable::ALL) ---
    Account = 0,
    AccountMetadata = 1,
    AccountRamCorrection = 2,
    GlobalProperty = 3,
    ProtocolState = 4,
    DynamicGlobalProperty = 5,
    BlockSummary = 6,
    Transaction = 7,
    GeneratedTransaction = 8,
    TableId = 9,
    Code = 10,
    DatabaseHeader = 11,
    KeyValue = 12,
    Index64 = 13,
    Index128 = 14,
    Index256 = 15,
    IndexDouble = 16,
    IndexLongDouble = 17,
    Permission = 18,
    PermissionUsage = 19,
    PermissionLink = 20,
    ResourceLimits = 21,
    ResourceUsage = 22,
    ResourceLimitsState = 23,
    ResourceLimitsConfig = 24,

    // --- Non-chainbase snapshot state & fork extension preservation (25..=26) ---
    /// Non-chainbase Savanna/legacy `eosio::chain::block_state` (`BlockStateDataV8`).
    BlockState = 25,
    /// Preserved fork trailing extension bytes & unknown fork sections for lossless export.
    SnapshotMeta = 26,

    // --- Auxiliary secondary / expiration lookup indexes (27..=33) ---
    /// `(code, scope, table, secondary: u64 BE, primary_key: u64 BE)` -> `[]`.
    Index64BySecondary = 27,
    /// `(code, scope, table, secondary: u128 BE, primary_key: u64 BE)` -> `[]`.
    Index128BySecondary = 28,
    /// `(code, scope, table, Key256 BE, primary_key: u64 BE)` -> `[]`.
    Index256BySecondary = 29,
    /// `(code, scope, table, Float64Key sortable, primary_key: u64 BE)` -> raw `u64` LE bits.
    IndexDoubleBySecondary = 30,
    /// `(code, scope, table, Float128Key sortable, primary_key: u64 BE)` -> raw `[u8; 16]` LE bits.
    IndexLongDoubleBySecondary = 31,
    /// `(expiration: u32 BE, trx_id: [u8; 32])` -> `[]` for O(k) expired tx pruning.
    TransactionByExpiration = 32,
    /// `(sender: u64 BE, sender_id: u128 BE)` -> `trx_id: [u8; 32]`.
    GeneratedTransactionBySenderId = 33,
}

/// Total number of physical [`StorageSlot`]s.
pub const NUM_STORAGE_SLOTS: usize = 34;

impl StorageSlot {
    /// All 34 physical storage slots in index order.
    pub const ALL: [Self; NUM_STORAGE_SLOTS] = [
        Self::Account,
        Self::AccountMetadata,
        Self::AccountRamCorrection,
        Self::GlobalProperty,
        Self::ProtocolState,
        Self::DynamicGlobalProperty,
        Self::BlockSummary,
        Self::Transaction,
        Self::GeneratedTransaction,
        Self::TableId,
        Self::Code,
        Self::DatabaseHeader,
        Self::KeyValue,
        Self::Index64,
        Self::Index128,
        Self::Index256,
        Self::IndexDouble,
        Self::IndexLongDouble,
        Self::Permission,
        Self::PermissionUsage,
        Self::PermissionLink,
        Self::ResourceLimits,
        Self::ResourceUsage,
        Self::ResourceLimitsState,
        Self::ResourceLimitsConfig,
        Self::BlockState,
        Self::SnapshotMeta,
        Self::Index64BySecondary,
        Self::Index128BySecondary,
        Self::Index256BySecondary,
        Self::IndexDoubleBySecondary,
        Self::IndexLongDoubleBySecondary,
        Self::TransactionByExpiration,
        Self::GeneratedTransactionBySenderId,
    ];

    /// Maps a [`ChainbaseTable`] to its corresponding [`StorageSlot`].
    #[inline]
    #[must_use]
    pub const fn from_chainbase_table(table: ChainbaseTable) -> Self {
        match table {
            ChainbaseTable::Account => Self::Account,
            ChainbaseTable::AccountMetadata => Self::AccountMetadata,
            ChainbaseTable::AccountRamCorrection => Self::AccountRamCorrection,
            ChainbaseTable::GlobalProperty => Self::GlobalProperty,
            ChainbaseTable::ProtocolState => Self::ProtocolState,
            ChainbaseTable::DynamicGlobalProperty => Self::DynamicGlobalProperty,
            ChainbaseTable::BlockSummary => Self::BlockSummary,
            ChainbaseTable::Transaction => Self::Transaction,
            ChainbaseTable::GeneratedTransaction => Self::GeneratedTransaction,
            ChainbaseTable::TableId => Self::TableId,
            ChainbaseTable::Code => Self::Code,
            ChainbaseTable::DatabaseHeader => Self::DatabaseHeader,
            ChainbaseTable::KeyValue => Self::KeyValue,
            ChainbaseTable::Index64 => Self::Index64,
            ChainbaseTable::Index128 => Self::Index128,
            ChainbaseTable::Index256 => Self::Index256,
            ChainbaseTable::IndexDouble => Self::IndexDouble,
            ChainbaseTable::IndexLongDouble => Self::IndexLongDouble,
            ChainbaseTable::Permission => Self::Permission,
            ChainbaseTable::PermissionUsage => Self::PermissionUsage,
            ChainbaseTable::PermissionLink => Self::PermissionLink,
            ChainbaseTable::ResourceLimits => Self::ResourceLimits,
            ChainbaseTable::ResourceUsage => Self::ResourceUsage,
            ChainbaseTable::ResourceLimitsState => Self::ResourceLimitsState,
            ChainbaseTable::ResourceLimitsConfig => Self::ResourceLimitsConfig,
        }
    }

    /// Maps this slot back to a [`ChainbaseTable`] if it represents one of the 25 primary tables.
    #[inline]
    #[must_use]
    pub const fn as_chainbase_table(self) -> Option<ChainbaseTable> {
        match self {
            Self::Account => Some(ChainbaseTable::Account),
            Self::AccountMetadata => Some(ChainbaseTable::AccountMetadata),
            Self::AccountRamCorrection => Some(ChainbaseTable::AccountRamCorrection),
            Self::GlobalProperty => Some(ChainbaseTable::GlobalProperty),
            Self::ProtocolState => Some(ChainbaseTable::ProtocolState),
            Self::DynamicGlobalProperty => Some(ChainbaseTable::DynamicGlobalProperty),
            Self::BlockSummary => Some(ChainbaseTable::BlockSummary),
            Self::Transaction => Some(ChainbaseTable::Transaction),
            Self::GeneratedTransaction => Some(ChainbaseTable::GeneratedTransaction),
            Self::TableId => Some(ChainbaseTable::TableId),
            Self::Code => Some(ChainbaseTable::Code),
            Self::DatabaseHeader => Some(ChainbaseTable::DatabaseHeader),
            Self::KeyValue => Some(ChainbaseTable::KeyValue),
            Self::Index64 => Some(ChainbaseTable::Index64),
            Self::Index128 => Some(ChainbaseTable::Index128),
            Self::Index256 => Some(ChainbaseTable::Index256),
            Self::IndexDouble => Some(ChainbaseTable::IndexDouble),
            Self::IndexLongDouble => Some(ChainbaseTable::IndexLongDouble),
            Self::Permission => Some(ChainbaseTable::Permission),
            Self::PermissionUsage => Some(ChainbaseTable::PermissionUsage),
            Self::PermissionLink => Some(ChainbaseTable::PermissionLink),
            Self::ResourceLimits => Some(ChainbaseTable::ResourceLimits),
            Self::ResourceUsage => Some(ChainbaseTable::ResourceUsage),
            Self::ResourceLimitsState => Some(ChainbaseTable::ResourceLimitsState),
            Self::ResourceLimitsConfig => Some(ChainbaseTable::ResourceLimitsConfig),
            Self::BlockState
            | Self::SnapshotMeta
            | Self::Index64BySecondary
            | Self::Index128BySecondary
            | Self::Index256BySecondary
            | Self::IndexDoubleBySecondary
            | Self::IndexLongDoubleBySecondary
            | Self::TransactionByExpiration
            | Self::GeneratedTransactionBySenderId => None,
        }
    }

    /// Decodes a raw `u8` tag into a [`StorageSlot`].
    #[inline]
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        if (raw as usize) < NUM_STORAGE_SLOTS {
            Some(Self::ALL[raw as usize])
        } else {
            None
        }
    }

    /// Stable persistent table name used by embedded backends (`redb`).
    #[must_use]
    pub const fn table_name(self) -> &'static str {
        match self {
            Self::Account => "account",
            Self::AccountMetadata => "account_metadata",
            Self::AccountRamCorrection => "account_ram_correction",
            Self::GlobalProperty => "global_property",
            Self::ProtocolState => "protocol_state",
            Self::DynamicGlobalProperty => "dynamic_global_property",
            Self::BlockSummary => "block_summary",
            Self::Transaction => "transaction",
            Self::GeneratedTransaction => "generated_transaction",
            Self::TableId => "table_id",
            Self::Code => "code",
            Self::DatabaseHeader => "database_header",
            Self::KeyValue => "key_value",
            Self::Index64 => "index64",
            Self::Index128 => "index128",
            Self::Index256 => "index256",
            Self::IndexDouble => "index_double",
            Self::IndexLongDouble => "index_long_double",
            Self::Permission => "permission",
            Self::PermissionUsage => "permission_usage",
            Self::PermissionLink => "permission_link",
            Self::ResourceLimits => "resource_limits",
            Self::ResourceUsage => "resource_usage",
            Self::ResourceLimitsState => "resource_limits_state",
            Self::ResourceLimitsConfig => "resource_limits_config",
            Self::BlockState => "block_state",
            Self::SnapshotMeta => "snapshot_meta",
            Self::Index64BySecondary => "idx64_by_secondary",
            Self::Index128BySecondary => "idx128_by_secondary",
            Self::Index256BySecondary => "idx256_by_secondary",
            Self::IndexDoubleBySecondary => "idx_double_by_secondary",
            Self::IndexLongDoubleBySecondary => "idx_long_double_by_secondary",
            Self::TransactionByExpiration => "tx_by_expiration",
            Self::GeneratedTransactionBySenderId => "gen_tx_by_sender_id",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_exact_ship_coverage_and_table_counts() {
        assert_eq!(ChainbaseTable::ALL.len(), 25);

        let mut full = 0usize;
        let mut partial = 0usize;
        let mut omitted = 0usize;
        let mut controller = 0usize;
        let mut contract_db = 0usize;
        let mut auth = 0usize;
        let mut resource = 0usize;

        for table in ChainbaseTable::ALL {
            match table.emitted_by_ship() {
                ShipCoverage::Full => {
                    full += 1;
                    assert!(table.ship_table_name().is_some());
                }
                ShipCoverage::Partial => {
                    partial += 1;
                    assert!(table.ship_table_name().is_some());
                }
                ShipCoverage::Omitted => {
                    omitted += 1;
                    assert!(table.ship_table_name().is_none());
                }
            }
            match table.index_set() {
                IndexSet::Controller => controller += 1,
                IndexSet::ContractDatabase => contract_db += 1,
                IndexSet::Authorization => auth += 1,
                IndexSet::Resource => resource += 1,
            }
        }

        assert_eq!(full, 11, "expected 11 Full SHiP tables");
        assert_eq!(partial, 8, "expected 8 Partial SHiP tables");
        assert_eq!(full + partial, 19, "expected 19 emitted SHiP tables");
        assert_eq!(omitted, 6, "expected 6 Omitted SHiP tables");
        assert_eq!(full + partial + omitted, 25);

        assert_eq!(controller, 12);
        assert_eq!(contract_db, 6);
        assert_eq!(auth, 3);
        assert_eq!(resource, 4);
    }

    #[test]
    fn critical_ship_gaps_are_explicitly_classified() {
        assert_eq!(
            ChainbaseTable::PermissionUsage.emitted_by_ship(),
            ShipCoverage::Omitted
        );
        assert_eq!(
            ChainbaseTable::BlockSummary.emitted_by_ship(),
            ShipCoverage::Omitted
        );
        assert_eq!(
            ChainbaseTable::Transaction.emitted_by_ship(),
            ShipCoverage::Omitted
        );
        assert_eq!(
            ChainbaseTable::ProtocolState.emitted_by_ship(),
            ShipCoverage::Partial
        );
        assert_eq!(
            ChainbaseTable::TableId.emitted_by_ship(),
            ShipCoverage::Partial
        );
        assert_eq!(
            ChainbaseTable::Code.emitted_by_ship(),
            ShipCoverage::Partial
        );
        assert!(!ChainbaseTable::DatabaseHeader.is_consensus_relevant());
        assert!(ChainbaseTable::PermissionUsage.in_v8_snapshot());
    }

    #[test]
    fn billable_size_constants_match_spring() {
        assert_eq!(
            ChainbaseTable::TableId.base_billable_size_bytes(),
            Some(112)
        );
        assert_eq!(
            ChainbaseTable::KeyValue.base_billable_size_bytes(),
            Some(112)
        );
        assert_eq!(
            ChainbaseTable::Index64.base_billable_size_bytes(),
            Some(128)
        );
        assert_eq!(
            ChainbaseTable::Index128.base_billable_size_bytes(),
            Some(144)
        );
        assert_eq!(
            ChainbaseTable::Index256.base_billable_size_bytes(),
            Some(160)
        );
        assert_eq!(
            ChainbaseTable::IndexDouble.base_billable_size_bytes(),
            Some(128)
        );
        assert_eq!(
            ChainbaseTable::IndexLongDouble.base_billable_size_bytes(),
            Some(144)
        );
        assert_eq!(
            ChainbaseTable::GeneratedTransaction.base_billable_size_bytes(),
            Some(272)
        );
        assert_eq!(
            ChainbaseTable::PermissionLink.base_billable_size_bytes(),
            Some(144)
        );
        assert_eq!(
            ChainbaseTable::Permission.base_billable_size_bytes(),
            Some(288)
        );
    }

    #[test]
    fn storage_slots_round_trip_and_names_are_unique() {
        let mut names = std::collections::BTreeSet::new();
        for (idx, slot) in StorageSlot::ALL.iter().enumerate() {
            assert_eq!(*slot as usize, idx);
            assert_eq!(StorageSlot::from_u8(idx as u8), Some(*slot));
            assert!(names.insert(slot.table_name()));
        }
        for table in ChainbaseTable::ALL {
            let slot = StorageSlot::from_chainbase_table(table);
            assert_eq!(slot.as_chainbase_table(), Some(table));
        }
    }
}

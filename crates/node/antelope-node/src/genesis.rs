//! Deterministic Spring legacy and Savanna genesis state.
//!
//! The Savanna bootstrap serves `antelope-node init-genesis` and
//! `antelope-node run --genesis-json`.
//!
//! Single shared implementation used by both entrypoints so there is **zero drift** between:
//! 1. `antelope-node init-genesis --spec ... --genesis-json ... --out genesis.bin` followed by
//!    `antelope-node run --snapshot genesis.bin`, and
//! 2. `antelope-node run --spec ... --genesis-json ...` booting an empty `data_dir` directly
//!    into Savanna block `#1`.
//!
//! # Canonical `chain_id` Parity with `AntelopeIO/spring`
//! `chain_id = SHA-256(fc::raw::pack(SpringGenesisState))` is computed strictly from the 3
//! standard Spring `genesis.json` fields (`initial_timestamp`, `initial_key`,
//! `initial_configuration`) and NEVER includes the optional `"savanna"` JSON extension,
//! matching Spring `nodeos` bit-for-bit.
//!
//! Zero `unsafe` code.

use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use antelope_chain::{
    ACCOUNT_FLAG_PRIVILEGED, ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE, Authority, ChainPermissionRow,
    MAX_FINALIZER_DESCRIPTION_SIZE, MAX_FINALIZERS, PermissionLevelWeight, ProtocolFeature,
    SavannaChainController, SystemAccounts, alcor_mldsa_verify_feature_digest, eos_percent,
    put_chain_permission, validate_chain_config_v1, well_known_name,
};
use antelope_crypto::{
    bls_public_key_from_str, format_public_key, parse_ecdsa_public_key_str, parse_public_key_str,
};
use antelope_finality::{
    FinalizerAuthority, FinalizerPolicy, QuorumThresholds, SavannaBlockHeaderState,
};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, ChainSpec, Checksum256,
    FcEncode, FcWriter, FinalityExtension, FinalityLeafNode, HeaderExtension,
    IncrementalMerkleTree, KeyWeight, LegacyProducerKey, LegacyProducerSchedule, Name,
    PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, QcClaim, SavannaValidState,
    SignedBlock, SignedBlockHeader, WirePublicKey, WireSignature,
};
use antelope_state::types::{
    AccountMetadataRow, AccountRow, ActivatedProtocolFeature, BlockSummaryRow, ChainConfig,
    DynamicGlobalPropertyRow, ElasticLimitParameters, GlobalPropertyRow,
    ProducerAuthoritySchedule as StateProducerAuthoritySchedule, ProtocolStateRow, Ratio,
    ResourceLimitsConfigRow, ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow,
    UsageAccumulator, WasmConfig as StateWasmConfig,
};
use antelope_state::{
    ChainState, FinalizedBackend, FinalizedCheckpointV2, ReversibleLimits, SINGLETON_KEY,
    SnapshotExportSummary, StorageSlot,
};
use antelope_wasm_frontend::{WasmConfig as FrontendWasmConfig, whitelisted_intrinsics_for_mask};
use anyhow::{Context, Result, anyhow, bail, ensure};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Deserializer, Serialize, de};
use sha2::{Digest, Sha256};

use crate::block_log_spring::{SpringChainConfigV0, SpringGenesisState};
use crate::http_api::format_time_point_us;
use crate::segment_catalog::sync_dir;

/// Spring `config::default_max_action_return_value_size` (`256` bytes).
pub const SPRING_DEFAULT_MAX_ACTION_RETURN_VALUE_SIZE: u32 = 256;

/// Spring default genesis block number (`1`).
pub const GENESIS_BLOCK_NUM: u32 = 1;

static GENESIS_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Spring-compatible `genesis.json` with an optional `"savanna"` section for initializing a
/// Savanna instant-finality chain directly at block `#1`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisJson {
    /// ISO-8601 UTC timestamp (e.g. `"2026-12-10T00:00:00.000"` or `"2026-12-10T00:00:00.000Z"`).
    pub initial_timestamp: String,
    /// Initial privileged system account (`eosio`) public key (`EOS...`, `PUB_K1_...`, `PUB_R1_...`).
    pub initial_key: String,
    /// Standard 17-field Spring `chain_config_v0` (omitted fields fall back to Spring defaults).
    #[serde(default)]
    pub initial_configuration: GenesisConfigurationJson,
    /// Optional Savanna genesis bootstrap parameters (NEVER hashed into `chain_id`).
    #[serde(default)]
    pub savanna: Option<SavannaGenesisJson>,
}

fn default_max_block_net_usage() -> u64 {
    SpringChainConfigV0::default().max_block_net_usage
}
fn default_target_block_net_usage_pct() -> u32 {
    SpringChainConfigV0::default().target_block_net_usage_pct
}
fn default_max_transaction_net_usage() -> u32 {
    SpringChainConfigV0::default().max_transaction_net_usage
}
fn default_base_per_transaction_net_usage() -> u32 {
    SpringChainConfigV0::default().base_per_transaction_net_usage
}
fn default_net_usage_leeway() -> u32 {
    SpringChainConfigV0::default().net_usage_leeway
}
fn default_context_free_discount_net_usage_num() -> u32 {
    SpringChainConfigV0::default().context_free_discount_net_usage_num
}
fn default_context_free_discount_net_usage_den() -> u32 {
    SpringChainConfigV0::default().context_free_discount_net_usage_den
}
fn default_max_block_cpu_usage() -> u32 {
    SpringChainConfigV0::default().max_block_cpu_usage
}
fn default_target_block_cpu_usage_pct() -> u32 {
    SpringChainConfigV0::default().target_block_cpu_usage_pct
}
fn default_max_transaction_cpu_usage() -> u32 {
    SpringChainConfigV0::default().max_transaction_cpu_usage
}
fn default_min_transaction_cpu_usage() -> u32 {
    SpringChainConfigV0::default().min_transaction_cpu_usage
}
fn default_max_transaction_lifetime() -> u32 {
    SpringChainConfigV0::default().max_transaction_lifetime
}
fn default_deferred_trx_expiration_window() -> u32 {
    SpringChainConfigV0::default().deferred_trx_expiration_window
}
fn default_max_transaction_delay() -> u32 {
    SpringChainConfigV0::default().max_transaction_delay
}
fn default_max_inline_action_size() -> u32 {
    SpringChainConfigV0::default().max_inline_action_size
}
fn default_max_inline_action_depth() -> u16 {
    SpringChainConfigV0::default().max_inline_action_depth
}
fn default_max_authority_depth() -> u16 {
    SpringChainConfigV0::default().max_authority_depth
}
fn default_finalizer_weight() -> u32 {
    1
}

/// Deserializes a JSON integer or stringified unsigned integer into `u64` (Spring JSON tooling
/// occasionally emits 64-bit fields such as `max_block_net_usage` as strings).
fn deserialize_u64_or_str<'de, D>(deserializer: D) -> std::result::Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    struct U64OrStrVisitor;

    impl de::Visitor<'_> for U64OrStrVisitor {
        type Value = u64;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a non-negative 64-bit integer or decimal string")
        }

        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            u64::try_from(v).map_err(|_| E::custom(format!("expected non-negative u64, got {v}")))
        }

        fn visit_str<E>(self, s: &str) -> std::result::Result<Self::Value, E>
        where
            E: de::Error,
        {
            s.trim()
                .parse::<u64>()
                .map_err(|_| E::custom(format!("invalid u64 string '{s}'")))
        }
    }

    deserializer.deserialize_any(U64OrStrVisitor)
}

/// Standard 17-field Spring `initial_configuration` JSON object with Spring defaults for any
/// omitted field.
///
/// Unknown/historical fields (such as EOSIO/Leap `max_ram_size`,
/// `max_generated_transaction_count`, or `max_action_return_value_size`) are ignored during
/// deserialization to match Spring's `fc::from_variant` for `chain_config_v0`, and are never
/// hashed into `chain_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct GenesisConfigurationJson {
    #[serde(
        default = "default_max_block_net_usage",
        deserialize_with = "deserialize_u64_or_str"
    )]
    pub max_block_net_usage: u64,
    #[serde(default = "default_target_block_net_usage_pct")]
    pub target_block_net_usage_pct: u32,
    #[serde(default = "default_max_transaction_net_usage")]
    pub max_transaction_net_usage: u32,
    #[serde(default = "default_base_per_transaction_net_usage")]
    pub base_per_transaction_net_usage: u32,
    #[serde(default = "default_net_usage_leeway")]
    pub net_usage_leeway: u32,
    #[serde(default = "default_context_free_discount_net_usage_num")]
    pub context_free_discount_net_usage_num: u32,
    #[serde(default = "default_context_free_discount_net_usage_den")]
    pub context_free_discount_net_usage_den: u32,
    #[serde(default = "default_max_block_cpu_usage")]
    pub max_block_cpu_usage: u32,
    #[serde(default = "default_target_block_cpu_usage_pct")]
    pub target_block_cpu_usage_pct: u32,
    #[serde(default = "default_max_transaction_cpu_usage")]
    pub max_transaction_cpu_usage: u32,
    #[serde(default = "default_min_transaction_cpu_usage")]
    pub min_transaction_cpu_usage: u32,
    #[serde(default = "default_max_transaction_lifetime")]
    pub max_transaction_lifetime: u32,
    #[serde(default = "default_deferred_trx_expiration_window")]
    pub deferred_trx_expiration_window: u32,
    #[serde(default = "default_max_transaction_delay")]
    pub max_transaction_delay: u32,
    #[serde(default = "default_max_inline_action_size")]
    pub max_inline_action_size: u32,
    #[serde(default = "default_max_inline_action_depth")]
    pub max_inline_action_depth: u16,
    #[serde(default = "default_max_authority_depth")]
    pub max_authority_depth: u16,
}

impl Default for GenesisConfigurationJson {
    fn default() -> Self {
        Self::from(SpringChainConfigV0::default())
    }
}

impl From<SpringChainConfigV0> for GenesisConfigurationJson {
    fn from(c: SpringChainConfigV0) -> Self {
        Self {
            max_block_net_usage: c.max_block_net_usage,
            target_block_net_usage_pct: c.target_block_net_usage_pct,
            max_transaction_net_usage: c.max_transaction_net_usage,
            base_per_transaction_net_usage: c.base_per_transaction_net_usage,
            net_usage_leeway: c.net_usage_leeway,
            context_free_discount_net_usage_num: c.context_free_discount_net_usage_num,
            context_free_discount_net_usage_den: c.context_free_discount_net_usage_den,
            max_block_cpu_usage: c.max_block_cpu_usage,
            target_block_cpu_usage_pct: c.target_block_cpu_usage_pct,
            max_transaction_cpu_usage: c.max_transaction_cpu_usage,
            min_transaction_cpu_usage: c.min_transaction_cpu_usage,
            max_transaction_lifetime: c.max_transaction_lifetime,
            deferred_trx_expiration_window: c.deferred_trx_expiration_window,
            max_transaction_delay: c.max_transaction_delay,
            max_inline_action_size: c.max_inline_action_size,
            max_inline_action_depth: c.max_inline_action_depth,
            max_authority_depth: c.max_authority_depth,
        }
    }
}

impl From<GenesisConfigurationJson> for SpringChainConfigV0 {
    fn from(c: GenesisConfigurationJson) -> Self {
        Self {
            max_block_net_usage: c.max_block_net_usage,
            target_block_net_usage_pct: c.target_block_net_usage_pct,
            max_transaction_net_usage: c.max_transaction_net_usage,
            base_per_transaction_net_usage: c.base_per_transaction_net_usage,
            net_usage_leeway: c.net_usage_leeway,
            context_free_discount_net_usage_num: c.context_free_discount_net_usage_num,
            context_free_discount_net_usage_den: c.context_free_discount_net_usage_den,
            max_block_cpu_usage: c.max_block_cpu_usage,
            target_block_cpu_usage_pct: c.target_block_cpu_usage_pct,
            max_transaction_cpu_usage: c.max_transaction_cpu_usage,
            min_transaction_cpu_usage: c.min_transaction_cpu_usage,
            max_transaction_lifetime: c.max_transaction_lifetime,
            deferred_trx_expiration_window: c.deferred_trx_expiration_window,
            max_transaction_delay: c.max_transaction_delay,
            max_inline_action_size: c.max_inline_action_size,
            max_inline_action_depth: c.max_inline_action_depth,
            max_authority_depth: c.max_authority_depth,
        }
    }
}

/// Optional `"savanna"` extension object inside `genesis.json` (never hashed into `chain_id`).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SavannaGenesisJson {
    /// Initial BLS12-381 Savanna finalizer set (generation 1).
    pub initial_finalizers: Option<Vec<GenesisFinalizerJson>>,
    /// Quorum threshold for generation 1 (defaults to standard BFT `floor(2*W/3) + 1`).
    pub finalizer_threshold: Option<u64>,
    /// Initial active block producers (defaults to `[spec.identity.system_account]` with `initial_key`).
    pub initial_producers: Option<Vec<GenesisProducerJson>>,
    /// Activated protocol features at block `#1` (defaults to `"all_spring"` — all 23 Spring builtins).
    pub activated_features: Option<GenesisActivatedFeatures>,
}

/// Finalizer entry under `savanna.initial_finalizers`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisFinalizerJson {
    /// Human-readable finalizer description (`<= 256` bytes).
    #[serde(default)]
    pub description: String,
    /// Voting weight (`>= 1`, default `1`).
    #[serde(default = "default_finalizer_weight")]
    pub weight: u32,
    /// Spring BLS12-381 public key (`PUB_BLS_...`).
    pub public_key: String,
}

/// Initial block producer entry under `savanna.initial_producers`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisProducerJson {
    /// Antelope producer account name (e.g. `"eosio"`, `"proda"`).
    pub producer_name: String,
    /// Producer block-signing public key (`EOS...`, `PUB_K1_...`, `PUB_R1_...`, etc.).
    pub block_signing_key: String,
}

/// Protocol feature selector accepted by `savanna.activated_features`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum GenesisActivatedFeatures {
    /// Named preset (`"all_spring"`).
    Preset(String),
    /// Explicit list of Spring protocol feature codenames or 64-char hex digests.
    Explicit(Vec<String>),
}

/// Fully validated, deterministic Savanna genesis bundle shared by `init-genesis` and
/// `antelope-node run --genesis-json`.
#[derive(Debug, Clone)]
pub struct ResolvedGenesis {
    /// Standard 3-field Spring `genesis_state`.
    pub spring_genesis: SpringGenesisState,
    /// Canonical `fc::raw::pack(spring_genesis)` bytes.
    pub spring_genesis_bytes: Vec<u8>,
    /// Canonical `SHA-256(spring_genesis_bytes)` matching Spring `nodeos` bit-for-bit.
    pub chain_id: Checksum256,
    /// Aligned genesis block `#1` slot (`spec.timing.timestamp_ms_to_slot`).
    pub genesis_slot: BlockSlot,
    /// Exact Unix timestamp in microseconds for `genesis_slot`.
    pub genesis_slot_time_us: i64,
    /// Canonical string formatting of `initial_key`.
    pub initial_key_str: String,
    /// Validated generation-1 Savanna finalizer policy.
    pub active_finalizer_policy: FinalizerPolicy,
    /// Validated initial producer schedule (`version = 1`).
    pub initial_producers: Vec<ProducerAuthority>,
    /// Sorted set of activated protocol feature digests at block `#1`.
    pub activated_protocol_features: BTreeSet<Checksum256>,
    /// Exact whitelisted WASM intrinsics active at block `#1`.
    pub whitelisted_intrinsics: Vec<String>,
    /// `protocol_state_object.num_supported_key_types`.
    pub num_supported_key_types: u32,
    /// Verified Savanna header state for genesis block `#1`.
    pub header_state: SavannaBlockHeaderState,
    /// Savanna validation Merkle tree state with genesis leaf 0.
    pub valid_state: SavannaValidState,
    /// Chain specification used to resolve timing, identity, and extensions.
    pub spec: ChainSpec,
}

impl ResolvedGenesis {
    /// Canonical genesis block `#1` ID.
    #[must_use]
    pub const fn genesis_block_id(&self) -> Checksum256 {
        self.header_state.block_id()
    }

    /// Total cumulative finalizer weight across `active_finalizer_policy`.
    #[must_use]
    pub fn finalizer_total_weight(&self) -> u64 {
        self.active_finalizer_policy
            .total_weight()
            .expect("validated finalizer policy total weight")
    }
}

/// Machine-readable report produced by [`write_genesis_v8_snapshot_atomic`] and `init-genesis`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitGenesisReport {
    /// Final destination path of the written Spring v8 snapshot.
    pub snapshot_out: PathBuf,
    /// Canonical `chain_id` derived strictly from the 3 standard Spring fields.
    pub chain_id: String,
    /// Genesis block number (always `1`).
    pub genesis_block_num: u32,
    /// Canonical genesis block `#1` ID.
    pub genesis_block_id: String,
    /// Aligned genesis block `#1` ISO-8601 UTC timestamp.
    pub genesis_timestamp: String,
    /// Aligned genesis block `#1` wire slot.
    pub genesis_slot: u32,
    /// Canonical string formatting of `initial_key`.
    pub initial_key: String,
    /// Initial active producer account names.
    pub initial_producers: Vec<String>,
    /// Number of initial Savanna BLS12-381 finalizers.
    pub finalizer_count: usize,
    /// Finalizer quorum threshold.
    pub finalizer_threshold: u64,
    /// Finalizer cumulative total weight.
    pub finalizer_total_weight: u64,
    /// Number of activated protocol features at genesis block `#1`.
    pub activated_features_count: usize,
    /// Number of whitelisted WASM intrinsics at genesis block `#1`.
    pub whitelisted_intrinsics_count: usize,
    /// SHA-256 digest of the on-disk snapshot file (directly usable in `[chain].snapshot_sha256`).
    pub snapshot_sha256: String,
    /// SHA-256 digest of the uncompressed Spring v8 snapshot stream.
    pub uncompressed_sha256: String,
    /// On-disk snapshot size in bytes.
    pub file_bytes: u64,
    /// Uncompressed Spring v8 snapshot size in bytes.
    pub uncompressed_bytes: u64,
    /// Total rows serialized into the Spring v8 snapshot.
    pub total_rows: u64,
}

/// Parses an ISO-8601 UTC timestamp string (`YYYY-MM-DDTHH:MM:SS[.f..ffffff][Z|+00:00]`) into
/// exact microseconds since the Unix epoch (`fc::time_point`, `i64` LE).
pub fn parse_iso8601_to_us(ts: &str) -> Result<i64> {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        bail!("initial_timestamp must not be empty");
    }
    let body = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))
        .or_else(|| trimmed.strip_suffix("+00:00"))
        .unwrap_or(trimmed);

    let (date_part, time_part) = body.split_once('T').ok_or_else(|| {
        anyhow!("invalid ISO-8601 initial_timestamp '{ts}': expected YYYY-MM-DDTHH:MM:SS[.fff][Z]")
    })?;

    let date_fields: Vec<&str> = date_part.split('-').collect();
    if date_fields.len() != 3
        || date_fields[0].len() != 4
        || date_fields[1].len() != 2
        || date_fields[2].len() != 2
        || !date_fields
            .iter()
            .all(|f| f.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!(
            "invalid ISO-8601 date '{date_part}' in initial_timestamp '{ts}' (expected YYYY-MM-DD)"
        );
    }
    let year: i64 = date_fields[0]
        .parse()
        .with_context(|| format!("invalid year in initial_timestamp '{ts}'"))?;
    let month: u32 = date_fields[1]
        .parse()
        .with_context(|| format!("invalid month in initial_timestamp '{ts}'"))?;
    let day: u32 = date_fields[2]
        .parse()
        .with_context(|| format!("invalid day in initial_timestamp '{ts}'"))?;

    if !(1..=12).contains(&month) {
        bail!("month {month} out of range 1..=12 in initial_timestamp '{ts}'");
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        bail!(
            "day {day} out of range 1..={max_day} for {year:04}-{month:02} in initial_timestamp '{ts}'"
        );
    }

    let (hms_part, frac_us) = match time_part.split_once('.') {
        Some((hms, frac)) => {
            if frac.is_empty() || frac.len() > 6 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                bail!(
                    "invalid fractional seconds '.{frac}' in initial_timestamp '{ts}' (expected 1..=6 ASCII digits)"
                );
            }
            let raw: i64 = frac
                .parse()
                .with_context(|| format!("invalid fractional seconds in '{ts}'"))?;
            let scale = 10i64.pow((6 - frac.len()) as u32);
            (hms, raw * scale)
        }
        None => (time_part, 0i64),
    };

    let time_fields: Vec<&str> = hms_part.split(':').collect();
    if time_fields.len() != 3
        || !time_fields
            .iter()
            .all(|f| f.len() == 2 && f.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!("invalid ISO-8601 time '{hms_part}' in initial_timestamp '{ts}' (expected HH:MM:SS)");
    }
    let hour: i64 = time_fields[0]
        .parse()
        .with_context(|| format!("invalid hour in initial_timestamp '{ts}'"))?;
    let minute: i64 = time_fields[1]
        .parse()
        .with_context(|| format!("invalid minute in initial_timestamp '{ts}'"))?;
    let second: i64 = time_fields[2]
        .parse()
        .with_context(|| format!("invalid second in initial_timestamp '{ts}'"))?;

    if !(0..24).contains(&hour) || !(0..60).contains(&minute) || !(0..60).contains(&second) {
        bail!("time {hour:02}:{minute:02}:{second:02} out of range in initial_timestamp '{ts}'");
    }

    let days = days_from_civil(year, month, day);
    let unix_sec = days
        .checked_mul(86_400)
        .and_then(|v| v.checked_add(hour * 3_600 + minute * 60 + second))
        .ok_or_else(|| anyhow!("timestamp seconds overflow for '{ts}'"))?;
    let unix_us = unix_sec
        .checked_mul(1_000_000)
        .and_then(|v| v.checked_add(frac_us))
        .ok_or_else(|| anyhow!("timestamp microseconds overflow for '{ts}'"))?;
    Ok(unix_us)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact civil-date-to-days-since-1970-01-01 algorithm.
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn parse_genesis_public_key(raw: &str, spec: &ChainSpec, label: &str) -> Result<WirePublicKey> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "{label} must not be empty");
    let key = match parse_public_key_str(trimmed) {
        Ok(k) => k,
        Err(first_err) => {
            // Support custom legacy key prefixes (e.g. `TLOS...`) declared by `ChainSpec`.
            let prefix = spec.identity.default_key_prefix.trim();
            if !prefix.is_empty()
                && !prefix.eq_ignore_ascii_case("EOS")
                && !prefix.ends_with('_')
                && !trimmed.contains('_')
                && let Some(rest) = trimmed.strip_prefix(prefix)
            {
                parse_ecdsa_public_key_str(&format!("EOS{rest}"))
                    .map_err(|e| anyhow!("invalid {label} '{trimmed}': {e}"))?
            } else {
                return Err(anyhow!("invalid {label} '{trimmed}': {first_err}"));
            }
        }
    };
    let kt = key.key_type_name();
    ensure!(
        spec.supports_key_type(kt),
        "{label} uses key type '{kt}', which is not enabled by ChainSpec '{}'",
        spec.network.name
    );
    Ok(key)
}

fn validate_block_signing_key(key: &WirePublicKey, label: &str) -> Result<()> {
    ensure!(
        !matches!(
            key,
            WirePublicKey::Em(_) | WirePublicKey::Ed(_) | WirePublicKey::Tr(_)
        ),
        "{label} cannot use wallet-only key type '{}' for block signing",
        key.key_type_name()
    );
    Ok(())
}

/// Inputs needed to initialize the Spring legacy chain at its synthetic block #1.
#[derive(Debug, Clone)]
pub struct LegacySpringGenesisState {
    pub spring_genesis: SpringGenesisState,
    pub chain_id: Checksum256,
    pub genesis_block_id: Checksum256,
    pub header: BlockHeader,
    /// Spring initializes both the active and pending schedules to this version-0 schedule.
    pub initial_schedule: ProducerAuthoritySchedule,
    /// The pending schedule is hashed in the pre-WTMSIG wire format.
    pub pending_schedule_hash: Checksum256,
    pub activated_protocol_features: BTreeSet<Checksum256>,
    pub accounts: [LegacySpringGenesisAccount; 3],
}

#[derive(Debug, Clone)]
pub struct LegacySpringGenesisAccount {
    pub name: Name,
    pub privileged: bool,
    /// Permissions in parent-before-child order.
    pub permissions: Vec<LegacySpringGenesisPermission>,
}

#[derive(Debug, Clone)]
pub struct LegacySpringGenesisPermission {
    pub name: Name,
    pub parent: Option<Name>,
    pub authority: Authority,
}

const KNOWN_GENESIS_CONFIG_FIELDS: &[&str] = &[
    "max_block_net_usage",
    "target_block_net_usage_pct",
    "max_transaction_net_usage",
    "base_per_transaction_net_usage",
    "net_usage_leeway",
    "context_free_discount_net_usage_num",
    "context_free_discount_net_usage_den",
    "max_block_cpu_usage",
    "target_block_cpu_usage_pct",
    "max_transaction_cpu_usage",
    "min_transaction_cpu_usage",
    "max_transaction_lifetime",
    "deferred_trx_expiration_window",
    "max_transaction_delay",
    "max_inline_action_size",
    "max_inline_action_depth",
    "max_authority_depth",
];

const KNOWN_LEGACY_GENESIS_TOP_LEVEL_FIELDS: &[&str] =
    &["initial_timestamp", "initial_key", "initial_configuration"];

fn collect_unknown_keys<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    known: &[&str],
) -> Vec<&'a str> {
    let mut unknown: Vec<&'a str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !known.contains(key))
        .collect();
    unknown.sort_unstable();
    unknown
}

fn warn_unknown_genesis_config_fields(object: &serde_json::Map<String, serde_json::Value>) {
    let unknown = collect_unknown_keys(object, KNOWN_GENESIS_CONFIG_FIELDS);
    if !unknown.is_empty() {
        tracing::warn!(
            ignored_fields = ?unknown,
            "ignoring unknown/legacy fields in genesis.json initial_configuration (not part of SpringChainConfigV0 or chain_id)"
        );
    }
}

fn warn_unknown_legacy_genesis_top_level_fields(
    object: &serde_json::Map<String, serde_json::Value>,
) {
    let unknown = collect_unknown_keys(object, KNOWN_LEGACY_GENESIS_TOP_LEVEL_FIELDS);
    if !unknown.is_empty() {
        tracing::warn!(
            ignored_fields = ?unknown,
            "ignoring unknown/legacy top-level fields in plain Spring genesis.json (not hashed into chain_id)"
        );
    }
}

#[derive(Deserialize)]
struct LegacySpringGenesisJson {
    initial_timestamp: String,
    initial_key: String,
    initial_configuration: GenesisConfigurationJson,
}

/// Parses the three-field Spring genesis document and builds the legacy replay starting state.
/// An explicit chain ID and the spec's chain ID must both agree with the canonical hash.
pub fn resolve_legacy_spring_genesis(
    json: &str,
    spec: &ChainSpec,
    explicit_chain_id: Option<Checksum256>,
) -> Result<LegacySpringGenesisState> {
    spec.validate().context("invalid chain specification")?;
    let document: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(json).context("plain Spring genesis.json must be an object")?;
    ensure!(
        !document.contains_key("savanna"),
        "plain Spring genesis.json must not contain a `savanna` section (use Savanna genesis bootstrap instead)"
    );
    if let Some(configuration) = document.get("initial_configuration") {
        ensure!(
            configuration.is_object(),
            "initial_configuration in plain Spring genesis.json must be an object"
        );
    }
    // Deserialize the original document to retain duplicate-field checks.
    let parsed: LegacySpringGenesisJson =
        serde_json::from_str(json).context("invalid plain Spring genesis.json schema")?;
    warn_unknown_legacy_genesis_top_level_fields(&document);
    if let Some(serde_json::Value::Object(cfg)) = document.get("initial_configuration") {
        warn_unknown_genesis_config_fields(cfg);
    }
    let initial_timestamp_us = parse_iso8601_to_us(&parsed.initial_timestamp)?;
    let initial_key = parse_genesis_public_key(&parsed.initial_key, spec, "initial_key")?;
    validate_block_signing_key(&initial_key, "initial_key")?;
    let initial_configuration = parsed.initial_configuration.into();
    validate_chain_config_v1(
        &spring_config_to_chain_config(&initial_configuration),
        GENESIS_BLOCK_NUM,
    )
    .map_err(|e| anyhow!("invalid initial_configuration in genesis.json: {e}"))?;

    let spring_genesis = SpringGenesisState {
        initial_timestamp_us,
        initial_key,
        initial_configuration,
    };
    let chain_id = spring_genesis.compute_chain_id()?;
    if let Some(expected) = explicit_chain_id {
        ensure!(
            expected == chain_id,
            "explicit --chain-id / [chain].chain_id {expected} conflicts with canonical plain Spring genesis chain_id {chain_id}"
        );
    }
    ensure!(
        spec.network.chain_id == chain_id,
        "spec.chain_id {} conflicts with canonical plain Spring genesis chain_id {chain_id}",
        spec.network.chain_id
    );

    let timestamp = spec
        .timing
        .timestamp_ms_to_slot(initial_timestamp_us.div_euclid(1_000))
        .context("initial_timestamp is outside the chain spec's block-slot range")?;
    build_legacy_spring_genesis_state(spring_genesis, chain_id, timestamp, &spec.identity)
}

fn build_legacy_spring_genesis_state(
    spring_genesis: SpringGenesisState,
    chain_id: Checksum256,
    timestamp: BlockSlot,
    identity: &antelope_primitives::IdentitySpec,
) -> Result<LegacySpringGenesisState> {
    // Spring's synthetic block #1 overrides only the timestamp and action root.
    let header = BlockHeader {
        timestamp,
        action_mroot: chain_id,
        ..BlockHeader::default()
    };
    let genesis_block_id = header.block_id()?;

    let sys = SystemAccounts::from_identity(identity)?;
    let system = sys.system_account;
    let null_account = sys.null_account;
    let prods_account = sys.prods_account;
    let key = &spring_genesis.initial_key;
    let initial_schedule = ProducerAuthoritySchedule {
        version: 0,
        producers: vec![ProducerAuthority {
            producer_name: system,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: key.clone(),
                    weight: 1,
                }],
            }),
        }],
    };
    let legacy_schedule = LegacyProducerSchedule {
        version: 0,
        producers: vec![LegacyProducerKey {
            producer_name: system,
            block_signing_key: key.clone(),
        }],
    };
    let pending_schedule_hash =
        Checksum256::from_bytes(Sha256::digest(legacy_schedule.to_fc_bytes()?).into());

    let owner = well_known_name("owner");
    let active = well_known_name("active");
    let majority = well_known_name("prod.major");
    let minority = well_known_name("prod.minor");
    let permission = |name, parent, authority| LegacySpringGenesisPermission {
        name,
        parent,
        authority,
    };
    let system_authority = single_key_authority(key.clone());
    let producers_authority = Authority {
        accounts: vec![PermissionLevelWeight {
            permission: PermissionLevel {
                actor: system,
                permission: active,
            },
            weight: 1,
        }],
        ..unsatisfiable_authority()
    };

    Ok(LegacySpringGenesisState {
        spring_genesis,
        chain_id,
        genesis_block_id,
        header,
        initial_schedule,
        pending_schedule_hash,
        activated_protocol_features: BTreeSet::new(),
        accounts: [
            LegacySpringGenesisAccount {
                name: system,
                privileged: true,
                permissions: vec![
                    permission(owner, None, system_authority.clone()),
                    permission(active, Some(owner), system_authority),
                ],
            },
            LegacySpringGenesisAccount {
                name: null_account,
                privileged: false,
                permissions: vec![
                    permission(owner, None, unsatisfiable_authority()),
                    permission(active, Some(owner), unsatisfiable_authority()),
                ],
            },
            LegacySpringGenesisAccount {
                name: prods_account,
                privileged: false,
                permissions: vec![
                    permission(owner, None, unsatisfiable_authority()),
                    permission(active, Some(owner), producers_authority.clone()),
                    permission(majority, Some(active), producers_authority.clone()),
                    permission(minority, Some(majority), producers_authority),
                ],
            },
        ],
    })
}

/// Reads a `genesis.json` file from disk, parses it, and resolves all Savanna genesis fields
/// against `spec` and optional CLI/config `finalizer_key_overrides` (`PUB_BLS_...`).
pub fn load_and_resolve_genesis(
    path: impl AsRef<Path>,
    spec: &ChainSpec,
    finalizer_key_overrides: &[String],
) -> Result<ResolvedGenesis> {
    let path = path.as_ref();
    let contents = fs::read_to_string(path)
        .with_context(|| format!("failed reading genesis.json from {}", path.display()))?;
    parse_and_resolve_genesis_str(&contents, spec, finalizer_key_overrides)
        .with_context(|| format!("failed parsing genesis.json {}", path.display()))
}

/// Parses a `genesis.json` UTF-8 document and resolves all Savanna genesis fields against `spec`
/// and optional `finalizer_key_overrides` (`PUB_BLS_...`).
pub fn parse_and_resolve_genesis_str(
    json_str: &str,
    spec: &ChainSpec,
    finalizer_key_overrides: &[String],
) -> Result<ResolvedGenesis> {
    spec.validate().context("invalid chain specification")?;
    let parsed: GenesisJson =
        serde_json::from_str(json_str).context("invalid genesis.json schema")?;
    if let Ok(serde_json::Value::Object(doc)) = serde_json::from_str::<serde_json::Value>(json_str)
        && let Some(serde_json::Value::Object(cfg)) = doc.get("initial_configuration")
    {
        warn_unknown_genesis_config_fields(cfg);
    }
    resolve_genesis(parsed, spec, finalizer_key_overrides)
}

/// Validates a parsed [`GenesisJson`] and constructs the deterministic [`ResolvedGenesis`] for
/// Savanna block `#1`.
pub fn resolve_genesis(
    parsed: GenesisJson,
    spec: &ChainSpec,
    finalizer_key_overrides: &[String],
) -> Result<ResolvedGenesis> {
    spec.validate().context("invalid chain specification")?;

    // 1. Parse and validate the 3 standard Spring genesis fields.
    let initial_timestamp_us = parse_iso8601_to_us(&parsed.initial_timestamp)?;
    let initial_timestamp_ms = initial_timestamp_us.div_euclid(1_000);
    let genesis_slot = spec
        .timing
        .timestamp_ms_to_slot(initial_timestamp_ms)
        .with_context(|| {
            format!(
                "initial_timestamp '{}' precedes chain spec '{}' epoch ({}ms)",
                parsed.initial_timestamp, spec.network.name, spec.timing.epoch_ms
            )
        })?;
    let genesis_slot_time_us = spec
        .timing
        .slot_to_timestamp_us(genesis_slot)
        .context("genesis slot timestamp conversion overflow")?;

    let initial_key = parse_genesis_public_key(&parsed.initial_key, spec, "initial_key")?;
    let initial_key_str = format_public_key(&initial_key)
        .map_err(|e| anyhow!("failed formatting initial_key: {e}"))?;

    let spring_cfg: SpringChainConfigV0 = parsed.initial_configuration.into();
    let chain_cfg = spring_config_to_chain_config(&spring_cfg);
    validate_chain_config_v1(&chain_cfg, GENESIS_BLOCK_NUM)
        .map_err(|e| anyhow!("invalid initial_configuration in genesis.json: {e}"))?;

    // 2. Compute canonical Spring `chain_id` STRICTLY from the 3 standard fields.
    let spring_genesis = SpringGenesisState {
        initial_timestamp_us,
        initial_key: initial_key.clone(),
        initial_configuration: spring_cfg,
    };
    let spring_genesis_bytes = spring_genesis
        .to_fc_bytes()
        .map_err(|e| anyhow!("failed encoding SpringGenesisState: {e}"))?;
    let chain_id = spring_genesis
        .compute_chain_id()
        .map_err(|e| anyhow!("failed computing canonical chain_id: {e}"))?;
    ensure!(
        !chain_id.is_zero(),
        "computed canonical chain_id must not be all zeros"
    );

    let savanna = parsed.savanna.unwrap_or_default();

    // 3. Resolve Savanna BLS12-381 initial finalizer policy (never fabricate random keys!).
    let mut override_keys: Vec<&str> = Vec::with_capacity(finalizer_key_overrides.len());
    for (i, raw) in finalizer_key_overrides.iter().enumerate() {
        let trimmed = raw.trim();
        ensure!(
            !trimmed.is_empty(),
            "--finalizer-key / genesis_finalizer_keys[{i}] must not be empty"
        );
        override_keys.push(trimmed);
    }
    let json_had_finalizers = savanna
        .initial_finalizers
        .as_ref()
        .is_some_and(|list| !list.is_empty());

    let finalizers: Vec<FinalizerAuthority> = if !override_keys.is_empty() {
        let mut out = Vec::with_capacity(override_keys.len());
        for (i, raw_pk) in override_keys.iter().enumerate() {
            let pk = bls_public_key_from_str(raw_pk).map_err(|e| {
                anyhow!(
                    "invalid --finalizer-key / genesis_finalizer_keys[{i}] '{raw_pk}': {e} (expected PUB_BLS_...)"
                )
            })?;
            out.push(FinalizerAuthority {
                description: format!("fin-{i}"),
                weight: 1,
                public_key: pk,
            });
        }
        out
    } else if let Some(json_fins) = savanna.initial_finalizers.as_ref()
        && !json_fins.is_empty()
    {
        let mut out = Vec::with_capacity(json_fins.len());
        for (i, entry) in json_fins.iter().enumerate() {
            ensure!(
                entry.weight > 0,
                "savanna.initial_finalizers[{i}].weight must be >= 1"
            );
            ensure!(
                entry.description.len() <= MAX_FINALIZER_DESCRIPTION_SIZE,
                "savanna.initial_finalizers[{i}].description exceeds {MAX_FINALIZER_DESCRIPTION_SIZE} bytes"
            );
            let pk = bls_public_key_from_str(entry.public_key.trim()).map_err(|e| {
                anyhow!(
                    "invalid savanna.initial_finalizers[{i}].public_key '{}': {e} (expected PUB_BLS_...)",
                    entry.public_key
                )
            })?;
            let description = if entry.description.is_empty() {
                format!("fin-{i}")
            } else {
                entry.description.clone()
            };
            out.push(FinalizerAuthority {
                description,
                weight: u64::from(entry.weight),
                public_key: pk,
            });
        }
        out
    } else {
        bail!(
            "Savanna genesis requires at least one BLS12-381 finalizer public key: \
             set savanna.initial_finalizers in genesis.json or pass --finalizer-key <PUB_BLS_...> / \
             [chain].genesis_finalizer_keys (generate a key with `antelope-node keygen --type bls`)"
        );
    };

    ensure!(
        finalizers.len() <= MAX_FINALIZERS,
        "initial finalizer count {} exceeds Spring MAX_FINALIZERS ({MAX_FINALIZERS})",
        finalizers.len()
    );

    let total_weight: u64 = finalizers
        .iter()
        .try_fold(0u64, |acc, f| acc.checked_add(f.weight))
        .ok_or_else(|| anyhow!("sum of initial finalizer weights overflowed u64"))?;

    // If `--finalizer-key` overrode a non-empty `savanna.initial_finalizers`, recompute default
    // BFT quorum for the overridden key set rather than carrying over a mismatched threshold.
    let explicit_threshold = if !override_keys.is_empty() && json_had_finalizers {
        None
    } else {
        savanna.finalizer_threshold
    };
    let threshold = match explicit_threshold {
        Some(t) => {
            ensure!(
                t >= 1 && t <= total_weight,
                "invalid savanna.finalizer_threshold {t} for total weight {total_weight}: must satisfy 1 <= threshold <= {total_weight}"
            );
            t
        }
        None => {
            QuorumThresholds::standard_bft(total_weight)
                .map_err(|e| anyhow!("failed computing BFT finalizer threshold: {e}"))?
                .threshold
        }
    };

    let active_finalizer_policy = FinalizerPolicy {
        generation: 1,
        threshold,
        finalizers,
    };
    active_finalizer_policy
        .validate()
        .map_err(|e| anyhow!("invalid Savanna initial finalizer policy: {e}"))?;

    // 4. Resolve initial block producers (default: `[spec.identity.system_account]` with `initial_key`).
    let sys = SystemAccounts::from_identity(&spec.identity)?;
    let reserved_prods = Some(sys.prods_account);
    let reserved_null = Some(sys.null_account);
    let initial_producers: Vec<ProducerAuthority> = match savanna.initial_producers {
        None => {
            validate_block_signing_key(
                &initial_key,
                "initial_key (default initial producer block signing key)",
            )?;
            vec![single_key_producer(sys.system_account, initial_key.clone())]
        }
        Some(entries) => {
            ensure!(
                !entries.is_empty(),
                "savanna.initial_producers must not be empty (omit to default to '{}')",
                spec.identity.system_account
            );
            let mut seen_names = HashSet::with_capacity(entries.len());
            let mut out = Vec::with_capacity(entries.len());
            for (i, entry) in entries.iter().enumerate() {
                let prod_name = Name::from_str(entry.producer_name.trim()).with_context(|| {
                    format!(
                        "invalid savanna.initial_producers[{i}].producer_name '{}'",
                        entry.producer_name
                    )
                })?;
                ensure!(
                    !prod_name.is_empty(),
                    "savanna.initial_producers[{i}].producer_name must not be empty"
                );
                ensure!(
                    reserved_prods != Some(prod_name) && reserved_null != Some(prod_name),
                    "savanna.initial_producers[{i}].producer_name '{prod_name}' is a reserved system account"
                );
                ensure!(
                    seen_names.insert(prod_name),
                    "duplicate producer_name '{prod_name}' in savanna.initial_producers"
                );
                let label = format!("savanna.initial_producers[{i}].block_signing_key");
                let signing_key = parse_genesis_public_key(&entry.block_signing_key, spec, &label)?;
                validate_block_signing_key(&signing_key, &label)?;
                out.push(single_key_producer(prod_name, signing_key));
            }
            out
        }
    };

    // 5. Resolve activated protocol features & exact whitelisted WASM intrinsics.
    let (activated_protocol_features, whitelisted_intrinsics, num_supported_key_types) =
        resolve_activated_features(savanna.activated_features.as_ref(), spec)?;

    // 6. Construct Savanna genesis block `#1` header, `SavannaBlockHeaderState`, and `SavannaValidState`.
    let active_schedule = ProducerAuthoritySchedule {
        version: 1,
        producers: initial_producers.clone(),
    };
    let fin_diff = FinalizerPolicy::default()
        .create_diff(&active_finalizer_policy)
        .map_err(|e| anyhow!("failed building genesis finalizer policy diff: {e}"))?;
    let gen_fin_ext = FinalityExtension {
        qc_claim: QcClaim {
            block_num: GENESIS_BLOCK_NUM,
            is_strong_qc: false,
        },
        new_finalizer_policy_diff: Some(fin_diff),
        new_proposer_policy_diff: None,
    };
    let gen_header = BlockHeader {
        timestamp: genesis_slot,
        producer: initial_producers[0].producer_name,
        confirmed: 0,
        previous: Checksum256::ZERO,
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: 1,
        new_producers: None,
        header_extensions: vec![
            HeaderExtension::Finality(gen_fin_ext)
                .to_extension()
                .map_err(|e| anyhow!("failed encoding genesis FinalityExtension: {e}"))?,
        ],
    };
    debug_assert_eq!(gen_header.block_num(), GENESIS_BLOCK_NUM);

    let header_state = SavannaBlockHeaderState::from_savanna_genesis(
        gen_header,
        activated_protocol_features.clone(),
        active_schedule,
    )
    .map_err(|e| anyhow!("failed building Savanna genesis block_header_state: {e}"))?;

    let genesis_leaf = FinalityLeafNode::new(
        GENESIS_BLOCK_NUM,
        genesis_slot,
        BlockSlot::ZERO,
        header_state.strong_digest(),
        Checksum256::ZERO,
    );
    let mut validation_tree = IncrementalMerkleTree::default();
    validation_tree.append(
        genesis_leaf
            .digest()
            .map_err(|e| anyhow!("failed hashing genesis FinalityLeafNode: {e}"))?,
    );
    let valid_state = SavannaValidState {
        validation_mroots: vec![validation_tree.root()],
        validation_tree,
    };

    Ok(ResolvedGenesis {
        spring_genesis,
        spring_genesis_bytes,
        chain_id,
        genesis_slot,
        genesis_slot_time_us,
        initial_key_str,
        active_finalizer_policy,
        initial_producers,
        activated_protocol_features,
        whitelisted_intrinsics,
        num_supported_key_types,
        header_state,
        valid_state,
        spec: spec.clone(),
    })
}

fn single_key_producer(producer_name: Name, key: WirePublicKey) -> ProducerAuthority {
    ProducerAuthority {
        producer_name,
        authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
            threshold: 1,
            keys: vec![KeyWeight { key, weight: 1 }],
        }),
    }
}

fn spring_config_to_chain_config(c: &SpringChainConfigV0) -> ChainConfig {
    ChainConfig {
        max_block_net_usage: c.max_block_net_usage,
        target_block_net_usage_pct: c.target_block_net_usage_pct,
        max_transaction_net_usage: c.max_transaction_net_usage,
        base_per_transaction_net_usage: c.base_per_transaction_net_usage,
        net_usage_leeway: c.net_usage_leeway,
        context_free_discount_net_usage_num: c.context_free_discount_net_usage_num,
        context_free_discount_net_usage_den: c.context_free_discount_net_usage_den,
        max_block_cpu_usage: c.max_block_cpu_usage,
        target_block_cpu_usage_pct: c.target_block_cpu_usage_pct,
        max_transaction_cpu_usage: c.max_transaction_cpu_usage,
        min_transaction_cpu_usage: c.min_transaction_cpu_usage,
        max_transaction_lifetime: c.max_transaction_lifetime,
        deferred_trx_expiration_window: c.deferred_trx_expiration_window,
        max_transaction_delay: c.max_transaction_delay,
        max_inline_action_size: c.max_inline_action_size,
        max_inline_action_depth: c.max_inline_action_depth,
        max_authority_depth: c.max_authority_depth,
        max_action_return_value_size: SPRING_DEFAULT_MAX_ACTION_RETURN_VALUE_SIZE,
    }
}

fn resolve_activated_features(
    requested: Option<&GenesisActivatedFeatures>,
    spec: &ChainSpec,
) -> Result<(BTreeSet<Checksum256>, Vec<String>, u32)> {
    let alcor_mldsa_digest = alcor_mldsa_verify_feature_digest();
    let alcor_mldsa_enabled = spec
        .extensions
        .custom_features
        .iter()
        .any(|f| f == ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE);

    let mut digests = BTreeSet::new();
    match requested {
        None => {
            for f in ProtocolFeature::ALL {
                digests.insert(f.default_digest());
            }
        }
        Some(GenesisActivatedFeatures::Preset(preset)) => {
            let norm = preset.trim();
            if norm.eq_ignore_ascii_case("all_spring") {
                for f in ProtocolFeature::ALL {
                    digests.insert(f.default_digest());
                }
            } else {
                bail!(
                    "unknown savanna.activated_features preset '{preset}' (expected \"all_spring\" or an array of feature names / 64-char hex digests)"
                );
            }
        }
        Some(GenesisActivatedFeatures::Explicit(items)) => {
            for raw in items {
                let trimmed = raw.trim();
                ensure!(
                    !trimmed.is_empty(),
                    "empty entry in savanna.activated_features"
                );
                let upper = trimmed.to_ascii_uppercase();
                if let Some(builtin) = ProtocolFeature::from_codename(&upper) {
                    if let Some(gate) = builtin.custom_feature_gate() {
                        ensure!(
                            spec.extensions.custom_features.iter().any(|c| c == gate),
                            "protocol feature '{}' requires custom_features gate '{gate}' in ChainSpec '{}'",
                            builtin.codename(),
                            spec.network.name
                        );
                    }
                    digests.insert(builtin.default_digest());
                } else if upper == "ALCOR_MLDSA_VERIFY" || upper == "MLDSA_VERIFY" {
                    ensure!(
                        alcor_mldsa_enabled,
                        "protocol feature '{trimmed}' requires custom_features gate '{ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE}' in ChainSpec '{}'",
                        spec.network.name
                    );
                    digests.insert(alcor_mldsa_digest);
                } else if let Ok(hex_digest) = Checksum256::from_str(trimmed) {
                    if let Some(builtin) = ProtocolFeature::from_default_digest(&hex_digest)
                        && let Some(gate) = builtin.custom_feature_gate()
                    {
                        ensure!(
                            spec.extensions.custom_features.iter().any(|c| c == gate),
                            "protocol feature '{}' ({hex_digest}) requires custom_features gate '{gate}' in ChainSpec '{}'",
                            builtin.codename(),
                            spec.network.name
                        );
                    }
                    if hex_digest == alcor_mldsa_digest {
                        ensure!(
                            alcor_mldsa_enabled,
                            "protocol feature digest '{hex_digest}' (alcor_mldsa_verify) requires custom_features gate '{ALCOR_MLDSA_VERIFY_CUSTOM_FEATURE}' in ChainSpec '{}'",
                            spec.network.name
                        );
                    }
                    digests.insert(hex_digest);
                } else {
                    bail!(
                        "unrecognized protocol feature '{raw}' in savanna.activated_features \
                         (expected a Spring codename such as SAVANNA / PREACTIVATE_FEATURE or a 64-char hex digest)"
                    );
                }
            }
            ensure!(
                digests.contains(&ProtocolFeature::Savanna.default_digest()),
                "savanna.activated_features must include SAVANNA for Savanna genesis (or omit / use \"all_spring\")"
            );
            ensure!(
                digests.contains(&ProtocolFeature::PreactivateFeature.default_digest()),
                "savanna.activated_features must include PREACTIVATE_FEATURE for Savanna genesis (or omit / use \"all_spring\")"
            );
        }
    }

    let mut wasm_mask = 0u32;
    let mut has_webauthn = false;
    for digest in &digests {
        if let Some(f) = ProtocolFeature::from_default_digest(digest) {
            wasm_mask |= f.wasm_mask_bit();
            if f == ProtocolFeature::WebauthnKey {
                has_webauthn = true;
            }
        }
    }

    let mut whitelisted: Vec<String> = whitelisted_intrinsics_for_mask(wasm_mask)
        .into_iter()
        .map(str::to_owned)
        .collect();
    for custom in &spec.extensions.custom_intrinsics {
        if !whitelisted.iter().any(|existing| existing == custom) {
            whitelisted.push(custom.clone());
        }
    }
    // Named and raw genesis digests have already passed the chain-spec gate above.
    if digests.contains(&ProtocolFeature::ModernCryptoV2.default_digest()) {
        for sig in &antelope_wasm_frontend::MODERN_CRYPTO_V2_HOST_SIGNATURES {
            if !whitelisted.iter().any(|name| name == sig.name) {
                whitelisted.push(sig.name.to_owned());
            }
        }
    }
    if alcor_mldsa_enabled
        && digests.contains(&alcor_mldsa_digest)
        && !whitelisted.iter().any(|e| e == "mldsa_verify")
    {
        whitelisted.push("mldsa_verify".to_owned());
    }
    // Spring snapshots encode `protocol_state_object.whitelisted_intrinsics` as
    // `std::set<std::string>`.
    whitelisted.sort_unstable();
    whitelisted.dedup();

    // Must exceed the highest enabled `WirePublicKey::key_type_tag()` (`0=K1..9=FNDSA1024`,
    // `10=TR`) so `host_adapter` accepts all key types enabled by `spec`. The host also requires
    // the spec to name a type, so the tags below one that is enabled stay closed.
    let num_supported_key_types = if spec.supports_key_type("TR") {
        11
    } else if spec.supports_key_type("FNDSA1024") {
        10
    } else if spec.supports_key_type("FNDSA512") {
        9
    } else if spec.supports_key_type("MLDSA65") {
        8
    } else if spec.supports_key_type("LMS") {
        7
    } else if spec.supports_key_type("MLDSA") {
        6
    } else if spec.supports_key_type("ED") {
        5
    } else if spec.supports_key_type("EM") {
        4
    } else if has_webauthn {
        3
    } else {
        2
    };

    Ok((digests, whitelisted, num_supported_key_types))
}

/// Encodes `(SavannaBlockHeaderState, SavannaValidState)` into exact Spring v8
/// `eosio::chain::block_state` (`snapshot_block_state_data_v8`) wire bytes.
pub fn encode_v8_block_state_bytes(
    header_state: &SavannaBlockHeaderState,
    valid_state: &SavannaValidState,
) -> Result<Vec<u8>> {
    let bs = header_state.to_bootstrap();
    let mut w = FcWriter::new();
    let err = |e: antelope_primitives::CodecError| anyhow!("encode v8 block_state: {e}");

    false.fc_encode(&mut w).map_err(err)?; // no legacy bs_l
    true.fc_encode(&mut w).map_err(err)?; // has savanna bs
    bs.block_id.fc_encode(&mut w).map_err(err)?;
    bs.header.fc_encode(&mut w).map_err(err)?;
    let feats: Vec<Checksum256> = bs.activated_protocol_features.into_iter().collect();
    Some(feats).fc_encode(&mut w).map_err(err)?;
    bs.core.fc_encode(&mut w).map_err(err)?;
    Some(bs.active_finalizer_policy)
        .fc_encode(&mut w)
        .map_err(err)?;
    Some(bs.active_proposer_policy)
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.latest_proposed_proposer_policy
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.latest_pending_proposer_policy
        .fc_encode(&mut w)
        .map_err(err)?;
    let proposed_wrapped: Vec<(u32, Option<FinalizerPolicy>)> = bs
        .proposed_finalizer_policies
        .into_iter()
        .map(|(bn, pol)| (bn, Some(pol)))
        .collect();
    proposed_wrapped.fc_encode(&mut w).map_err(err)?;
    let pending_wrapped = bs.pending_finalizer_policy.map(|(bn, pol)| (bn, Some(pol)));
    pending_wrapped.fc_encode(&mut w).map_err(err)?;
    bs.latest_qc_claim_block_active_finalizer_policy
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.finalizer_policy_generation
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.last_pending_finalizer_policy_digest
        .fc_encode(&mut w)
        .map_err(err)?;
    bs.last_pending_finalizer_policy_start_timestamp
        .fc_encode(&mut w)
        .map_err(err)?;
    true.fc_encode(&mut w).map_err(err)?; // has valid_t
    valid_state
        .validation_tree
        .mask
        .fc_encode(&mut w)
        .map_err(err)?;
    valid_state
        .validation_tree
        .trees
        .fc_encode(&mut w)
        .map_err(err)?;
    valid_state
        .validation_mroots
        .fc_encode(&mut w)
        .map_err(err)?;
    Ok(w.into_bytes())
}

fn frontend_wasm_config_to_state(w: &FrontendWasmConfig) -> StateWasmConfig {
    StateWasmConfig {
        max_mutable_global_bytes: w.max_mutable_global_bytes,
        max_table_elements: w.max_table_elements,
        max_section_elements: w.max_section_elements,
        max_linear_memory_init: w.max_linear_memory_init,
        max_func_local_bytes: w.max_func_local_bytes,
        max_nested_structures: w.max_nested_structures,
        max_symbol_bytes: w.max_symbol_bytes,
        max_module_bytes: w.max_module_bytes,
        max_code_bytes: w.max_code_bytes,
        max_pages: w.max_pages,
        max_call_depth: w.max_call_depth,
    }
}

fn single_key_authority(key: WirePublicKey) -> Authority {
    Authority {
        threshold: 1,
        keys: vec![KeyWeight { key, weight: 1 }],
        accounts: Vec::new(),
        waits: Vec::new(),
    }
}

/// Spring's unsatisfiable null authority (`threshold = 1`, zero factors: `0 < 1`).
///
/// Never uses `threshold = 0`, which `AuthorityChecker` treats as unconditionally satisfied.
fn unsatisfiable_authority() -> Authority {
    Authority {
        threshold: 1,
        keys: Vec::new(),
        accounts: Vec::new(),
        waits: Vec::new(),
    }
}

// Spring reserves permission ID zero, which is emitted first in every v8 snapshot.
// The default object references usage ID zero, initially the system owner permission.
fn seed_reserved_permission<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    system_account: Name,
    genesis_time_us: i64,
) -> Result<()> {
    state.set_snapshot_first_permission(
        system_account.as_u64(),
        well_known_name("owner").as_u64(),
    )?;
    put_chain_permission(
        state,
        &ChainPermissionRow {
            parent: 0,
            owner: 0,
            name: 0,
            last_updated: 0,
            last_used: genesis_time_us,
            auth: Authority::default(),
        },
    )?;
    Ok(())
}

fn seed_account<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    name: Name,
    creation_slot: u32,
    (last_updated_us, last_used_us): (i64, i64),
    owner_auth: Authority,
    active_auth: Authority,
    privileged: bool,
) -> Result<()> {
    state.put_account(&AccountRow {
        name: name.as_u64(),
        creation_date: creation_slot,
        abi: Vec::new(),
    })?;
    state.put_account_metadata(&AccountMetadataRow {
        name: name.as_u64(),
        recv_sequence: 0,
        auth_sequence: 0,
        code_sequence: 0,
        abi_sequence: 0,
        code_hash: [0u8; 32],
        last_code_update: 0,
        flags: if privileged {
            ACCOUNT_FLAG_PRIVILEGED
        } else {
            0
        },
        vm_type: 0,
        vm_version: 0,
    })?;
    // Spring `create_native_account` charges the account and its two authorities.
    let ram_usage =
        antelope_chain::chain_newaccount_ram_delta(&owner_auth, &active_auth).unsigned_abs();
    let owner_perm = well_known_name("owner").as_u64();
    let active_perm = well_known_name("active").as_u64();
    for (perm, parent, auth) in [
        (owner_perm, 0u64, owner_auth),
        (active_perm, owner_perm, active_auth),
    ] {
        put_chain_permission(
            state,
            &ChainPermissionRow {
                owner: name.as_u64(),
                name: perm,
                parent,
                last_updated: last_updated_us,
                last_used: last_used_us,
                auth,
            },
        )
        .map_err(|e| anyhow!("failed writing genesis permission for {name}: {e}"))?;
    }
    state.put_resource_limits(&ResourceLimitsRow {
        owner: name.as_u64(),
        net_weight: -1,
        cpu_weight: -1,
        ram_bytes: -1,
    })?;
    state.put_resource_usage(&ResourceUsageRow {
        owner: name.as_u64(),
        net_usage: UsageAccumulator {
            last_ordinal: 0,
            value_ex: 0,
            consumed: 0,
        },
        cpu_usage: UsageAccumulator {
            last_ordinal: 0,
            value_ex: 0,
            consumed: 0,
        },
        ram_usage,
    })?;
    Ok(())
}

fn seed_genesis_globals<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    chain_cfg: &SpringChainConfigV0,
    initial_resources: &SpringChainConfigV0,
    chain_id: Checksum256,
    genesis_id: Checksum256,
    block_interval_ms: u64,
    protocol: ProtocolStateRow,
) -> Result<()> {
    state.put_global_property(&GlobalPropertyRow {
        proposed_schedule_block_num: None,
        proposed_schedule: StateProducerAuthoritySchedule {
            version: 0,
            producers: Vec::new(),
        },
        configuration: spring_config_to_chain_config(chain_cfg),
        chain_id: chain_id.0,
        wasm_configuration: frontend_wasm_config_to_state(&FrontendWasmConfig::SPRING_DEFAULT),
    })?;

    state.put_dynamic_global_property(&DynamicGlobalPropertyRow {
        global_action_sequence: 0,
    })?;

    state.put_protocol_state(&protocol)?;

    state.put_block_summary(
        (GENESIS_BLOCK_NUM & 0xFFFF) as u16,
        &BlockSummaryRow {
            block_id: genesis_id.0,
        },
    )?;

    // Exact Spring elastic resource limits matching `sync_resource_limits_block_parameters`.
    let interval_ms = block_interval_ms.max(1);
    let periods = u32::try_from(60_000u64 / interval_ms).unwrap_or(120).max(1);
    let account_window = u32::try_from((24 * 3_600 * 1_000u64) / interval_ms)
        .unwrap_or(172_800)
        .max(1);
    let contract_rate = Ratio {
        numerator: 99,
        denominator: 100,
    };
    let expand_rate = Ratio {
        numerator: 1_000,
        denominator: 999,
    };
    let rl_cfg = ResourceLimitsConfigRow {
        cpu_limit_parameters: ElasticLimitParameters {
            target: eos_percent(
                u64::from(initial_resources.max_block_cpu_usage),
                initial_resources.target_block_cpu_usage_pct,
            ),
            max: u64::from(initial_resources.max_block_cpu_usage),
            periods,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        net_limit_parameters: ElasticLimitParameters {
            target: eos_percent(
                initial_resources.max_block_net_usage,
                initial_resources.target_block_net_usage_pct,
            ),
            max: initial_resources.max_block_net_usage,
            periods,
            max_multiplier: 1_000,
            contract_rate,
            expand_rate,
        },
        account_cpu_usage_average_window: account_window,
        account_net_usage_average_window: account_window,
    };
    state.put_resource_limits_config(&rl_cfg)?;

    state.put_resource_limits_state(&ResourceLimitsStateRow {
        average_block_net_usage: UsageAccumulator {
            last_ordinal: 0,
            value_ex: 0,
            consumed: 0,
        },
        average_block_cpu_usage: UsageAccumulator {
            last_ordinal: 0,
            value_ex: 0,
            consumed: 0,
        },
        pending_net_usage: 0,
        pending_cpu_usage: 0,
        total_net_weight: 0,
        total_cpu_weight: 0,
        total_ram_bytes: 0,
        virtual_net_limit: rl_cfg.net_limit_parameters.max,
        virtual_cpu_limit: rl_cfg.cpu_limit_parameters.max,
    })?;
    Ok(())
}

/// Populates every required Spring v8 Savanna chainbase table into `state` for genesis block `#1`.
pub fn seed_genesis_chain_state<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    genesis: &ResolvedGenesis,
) -> Result<()> {
    let raw_bs = encode_v8_block_state_bytes(&genesis.header_state, &genesis.valid_state)?;
    state.put_slot(StorageSlot::BlockState, SINGLETON_KEY.to_vec(), raw_bs)?;
    seed_genesis_globals(
        state,
        &genesis.spring_genesis.initial_configuration,
        &genesis.spring_genesis.initial_configuration,
        genesis.chain_id,
        genesis.genesis_block_id(),
        genesis.spec.timing.block_interval_ms,
        ProtocolStateRow {
            activated_protocol_features: genesis
                .activated_protocol_features
                .iter()
                .map(|d| ActivatedProtocolFeature {
                    feature_digest: d.0,
                    activation_block_num: GENESIS_BLOCK_NUM,
                })
                .collect(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics: genesis.whitelisted_intrinsics.clone(),
            num_supported_key_types: genesis.num_supported_key_types,
        },
    )?;

    // Seed system account with `ACCOUNT_FLAG_PRIVILEGED` and `initial_key`,
    // plus standard `<prefix>prods` / `<prefix>null` system accounts and any distinct
    // `savanna.initial_producers` accounts.
    let sys = SystemAccounts::from_identity(&genesis.spec.identity)?;
    let creation_slot = genesis.genesis_slot.as_u32();
    // The direct Savanna genesis format initializes permission usage at the Unix epoch.
    let permission_times = (genesis.genesis_slot_time_us, 0);
    let mut seeded = HashSet::new();

    let system_account = sys.system_account;
    seed_reserved_permission(state, system_account, permission_times.1)?;
    let sys_auth = single_key_authority(genesis.spring_genesis.initial_key.clone());
    seed_account(
        state,
        system_account,
        creation_slot,
        permission_times,
        sys_auth.clone(),
        sys_auth,
        true,
    )?;
    seeded.insert(system_account);

    let active_perm_name = well_known_name("active");
    let prods_name = sys.prods_account;
    if !prods_name.is_empty() && seeded.insert(prods_name) {
        let n = genesis.initial_producers.len() as u32;
        let threshold = (n * 2) / 3 + 1;
        let mut accounts: Vec<PermissionLevelWeight> = genesis
            .initial_producers
            .iter()
            .map(|p| PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: p.producer_name,
                    permission: active_perm_name,
                },
                weight: 1,
            })
            .collect();
        accounts.sort_by_key(|a| (a.permission.actor, a.permission.permission));
        let prods_active_auth = Authority {
            threshold,
            keys: Vec::new(),
            accounts,
            waits: Vec::new(),
        };
        seed_account(
            state,
            prods_name,
            creation_slot,
            permission_times,
            unsatisfiable_authority(),
            prods_active_auth.clone(),
            false,
        )?;
        // Spring updates these two on every block (`update_producers_authority`) and cannot
        // apply a block without them.
        let majority = well_known_name("prod.major");
        let minority = well_known_name("prod.minor");
        for (name, parent, threshold) in [
            (majority, active_perm_name, n / 2 + 1),
            (minority, majority, n / 3 + 1),
        ] {
            put_chain_permission(
                state,
                &ChainPermissionRow {
                    owner: prods_name.as_u64(),
                    name: name.as_u64(),
                    parent: parent.as_u64(),
                    last_updated: permission_times.0,
                    last_used: permission_times.1,
                    auth: Authority {
                        threshold,
                        ..prods_active_auth.clone()
                    },
                },
            )?;
        }
    }

    let null_name = sys.null_account;
    if !null_name.is_empty() && seeded.insert(null_name) {
        seed_account(
            state,
            null_name,
            creation_slot,
            permission_times,
            unsatisfiable_authority(),
            unsatisfiable_authority(),
            false,
        )?;
    }

    for prod in &genesis.initial_producers {
        if !seeded.insert(prod.producer_name) {
            continue;
        }
        let prod_key = match &prod.authority {
            BlockSigningAuthority::V0(v0) => v0
                .keys
                .first()
                .map(|kw| kw.key.clone())
                .unwrap_or_else(|| genesis.spring_genesis.initial_key.clone()),
        };
        let auth = single_key_authority(prod_key);
        seed_account(
            state,
            prod.producer_name,
            creation_slot,
            permission_times,
            auth.clone(),
            auth,
            false,
        )?;
    }

    Ok(())
}

/// Populates the execution tables at Spring block 1, without installing a Savanna block state.
pub fn seed_legacy_genesis_chain_state<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    spec: &ChainSpec,
    genesis: &LegacySpringGenesisState,
) -> Result<()> {
    ensure!(
        genesis.chain_id == spec.network.chain_id,
        "legacy genesis chain ID mismatch"
    );
    let mut whitelisted_intrinsics: Vec<String> =
        whitelisted_intrinsics_for_mask(antelope_wasm_frontend::FEAT_GENESIS)
            .into_iter()
            .map(str::to_owned)
            .collect();
    for intrinsic in &spec.extensions.custom_intrinsics {
        if !whitelisted_intrinsics.contains(intrinsic) {
            whitelisted_intrinsics.push(intrinsic.clone());
        }
    }
    // Spring snapshots encode the intrinsic whitelist as std::set<std::string>.
    whitelisted_intrinsics.sort_unstable();
    seed_genesis_globals(
        state,
        &genesis.spring_genesis.initial_configuration,
        // Spring resource_limits_manager::initialize_database starts slow-start
        // from the resource_limits_config_object defaults. assemble_block first
        // installs the genesis JSON's limits when finishing block #2.
        &SpringChainConfigV0::default(),
        genesis.chain_id,
        genesis.genesis_block_id,
        spec.timing.block_interval_ms,
        ProtocolStateRow {
            activated_protocol_features: Vec::new(),
            preactivated_protocol_features: Vec::new(),
            whitelisted_intrinsics,
            num_supported_key_types: 2,
        },
    )?;
    let sys = SystemAccounts::from_identity(&spec.identity)?;
    let slot = genesis.header.timestamp.as_u32();
    let updated = spec.timing.slot_to_timestamp_us(genesis.header.timestamp)?;
    seed_reserved_permission(state, sys.system_account, updated)?;
    for account in &genesis.accounts {
        let [owner, active, extra @ ..] = account.permissions.as_slice() else {
            bail!(
                "legacy genesis account {} is missing its owner or active permission",
                account.name
            );
        };
        seed_account(
            state,
            account.name,
            slot,
            (updated, updated),
            owner.authority.clone(),
            active.authority.clone(),
            account.privileged,
        )?;
        if account.name == sys.system_account {
            // libraries/chain/eosio_contract_abi_bin.cpp, the fixed genesis ABI
            // retained by Spring for consensus with EOSIO 1.7 and 1.8. It is
            // installed free of RAM charges.
            state.put_account(&AccountRow {
                name: account.name.as_u64(),
                creation_date: slot,
                abi: include_bytes!("genesis_data/spring_eosio_abi.bin").to_vec(),
            })?;
        }
        for perm in extra {
            put_chain_permission(
                state,
                &ChainPermissionRow {
                    owner: account.name.as_u64(),
                    name: perm.name.as_u64(),
                    parent: perm.parent.map_or(0, Name::as_u64),
                    last_updated: updated,
                    last_used: updated,
                    auth: perm.authority.clone(),
                },
            )?;
        }
    }
    Ok(())
}

/// Builds Spring's unsigned synthetic block `#1` from a legacy genesis header.
#[must_use]
pub fn legacy_genesis_signed_block_from_header(header: BlockHeader) -> SignedBlock {
    SignedBlock {
        signed_header: SignedBlockHeader {
            header,
            producer_signature: WireSignature::K1([0; 65]),
        },
        transactions: Vec::new(),
        block_extensions: Vec::new(),
    }
}

/// Builds Spring's unsigned synthetic block `#1` from a resolved [`LegacySpringGenesisState`].
#[must_use]
pub fn legacy_genesis_signed_block(genesis: &LegacySpringGenesisState) -> SignedBlock {
    legacy_genesis_signed_block_from_header(genesis.header.clone())
}

/// Seeds the legacy Spring genesis tables, encodes the block `#1` legacy `block_state` and
/// finalized checkpoint, flushes everything atomically into the finalized backend, and syncs it.
pub fn seed_legacy_genesis_checkpoint_state<B: FinalizedBackend>(
    state: &mut ChainState<B>,
    spec: &ChainSpec,
    genesis: &LegacySpringGenesisState,
) -> Result<()> {
    let replay = antelope_chain::legacy_dpos::LegacyReplayState::from_genesis(
        spec.clone(),
        genesis.header.timestamp,
        genesis.spring_genesis.initial_key.clone(),
    )?;
    ensure!(
        replay.block_id() == genesis.genesis_block_id,
        "legacy genesis block ID mismatch"
    );
    let block_state_bytes = replay.encode_genesis_checkpoint()?;
    let block_time_us = spec.timing.slot_to_timestamp_us(genesis.header.timestamp)?;
    seed_legacy_genesis_chain_state(state, spec, genesis)?;
    state.put_block_state_raw_staged(block_state_bytes)?;
    state.put_checkpoint_v2_staged(FinalizedCheckpointV2 {
        block_num: GENESIS_BLOCK_NUM,
        block_id: genesis.genesis_block_id.0,
        block_time_us,
    })?;
    state.flush_uncommitted_to_finalized()?;
    state.sync_backend()?;
    state.set_committed_lib_block_num(GENESIS_BLOCK_NUM);
    Ok(())
}

/// Builds the exact 25-section Spring v8 Savanna genesis snapshot in memory using the shared
/// deterministic builder, verifying that [`SavannaChainController`] initializes cleanly from it.
pub fn build_genesis_v8_snapshot_bytes(
    genesis: &ResolvedGenesis,
) -> Result<(Vec<u8>, SnapshotExportSummary)> {
    let mut state = ChainState::new_in_memory(ReversibleLimits::default());
    seed_genesis_chain_state(&mut state, genesis)?;

    // Self-verify that the seeded genesis state initializes `SavannaChainController` cleanly
    // and that the controller's v8 block_state encoding matches bit-for-bit.
    let mut spec_with_cid = genesis.spec.clone();
    spec_with_cid.network.chain_id = genesis.chain_id;
    let ctrl = SavannaChainController::from_chain_state(spec_with_cid, state)
        .context("internal error: seeded Savanna genesis state failed controller validation")?;
    let expected_bs = ctrl
        .encode_v8_block_state_bytes()
        .context("internal error: re-encoding genesis v8 block_state failed")?;
    let stored_bs = ctrl
        .state()
        .get_block_state_raw()?
        .ok_or_else(|| anyhow!("internal error: missing genesis block_state"))?;
    ensure!(
        expected_bs == stored_bs,
        "internal error: seeded genesis v8 block_state diverged from controller encoding"
    );

    let mut out = Vec::with_capacity(2 * 1024 * 1024 + 64 * 1024);
    let summary = ctrl
        .state()
        .export_to_v8_snapshot_writer(&mut out)
        .context("failed serializing Spring v8 genesis snapshot")?;
    Ok((out, summary))
}

fn sha256_file(path: &Path) -> Result<(Checksum256, u64)> {
    let mut file = File::open(path)
        .with_context(|| format!("failed opening {} for SHA-256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .with_context(|| format!("failed reading {} for SHA-256", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok((Checksum256::from_bytes(digest), total))
}

/// Atomically writes a Spring v8 Savanna genesis snapshot (`.bin` or `.bin.gz`) to `out_path`
/// via sibling temp file + `sync_all` + atomic rename, returning full operator metadata including
/// the on-disk `snapshot_sha256` suitable for `[chain].snapshot_sha256`.
pub fn write_genesis_v8_snapshot_atomic(
    genesis: &ResolvedGenesis,
    out_path: &Path,
) -> Result<InitGenesisReport> {
    let ext = out_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if matches!(ext.as_deref(), Some("zst" | "zstd")) {
        bail!(
            "unsupported snapshot export extension '.{}' for {}: use .bin (uncompressed) or .bin.gz (gzip)",
            ext.unwrap_or_default(),
            out_path.display()
        );
    }
    let is_gz = ext.as_deref() == Some("gz");

    let (raw_bytes, summary) = build_genesis_v8_snapshot_bytes(genesis)?;

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .with_context(|| format!("failed creating snapshot directory {}", parent.display()))?;

    let file_name = out_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("genesis.bin");
    let seq = GENESIS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".tmp-{}-{seq}-{file_name}", std::process::id()));

    let write_res = (|| -> Result<()> {
        let file = File::create(&tmp_path).with_context(|| {
            format!("failed creating temporary snapshot {}", tmp_path.display())
        })?;
        if is_gz {
            let mut gz = GzEncoder::new(BufWriter::new(file), Compression::fast());
            gz.write_all(&raw_bytes)?;
            let mut buf_w = gz.finish()?;
            buf_w.flush()?;
            buf_w.get_ref().sync_all()?;
        } else {
            let mut buf_w = BufWriter::new(file);
            buf_w.write_all(&raw_bytes)?;
            buf_w.flush()?;
            buf_w.get_ref().sync_all()?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let (file_sha256, file_bytes) = match sha256_file(&tmp_path) {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    };

    if let Err(rename_err) = fs::rename(&tmp_path, out_path) {
        if out_path.exists() {
            let _ = fs::remove_file(out_path);
            if let Err(retry_err) = fs::rename(&tmp_path, out_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(retry_err).with_context(|| {
                    format!(
                        "failed atomically renaming {} -> {}",
                        tmp_path.display(),
                        out_path.display()
                    )
                });
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(rename_err).with_context(|| {
                format!(
                    "failed atomically renaming {} -> {}",
                    tmp_path.display(),
                    out_path.display()
                )
            });
        }
    }
    let _ = sync_dir(parent);

    Ok(InitGenesisReport {
        snapshot_out: out_path.to_path_buf(),
        chain_id: genesis.chain_id.to_string(),
        genesis_block_num: GENESIS_BLOCK_NUM,
        genesis_block_id: genesis.genesis_block_id().to_string(),
        genesis_timestamp: format_time_point_us(genesis.genesis_slot_time_us),
        genesis_slot: genesis.genesis_slot.as_u32(),
        initial_key: genesis.initial_key_str.clone(),
        initial_producers: genesis
            .initial_producers
            .iter()
            .map(|p| p.producer_name.to_string())
            .collect(),
        finalizer_count: genesis.active_finalizer_policy.finalizers.len(),
        finalizer_threshold: genesis.active_finalizer_policy.threshold,
        finalizer_total_weight: genesis.finalizer_total_weight(),
        activated_features_count: genesis.activated_protocol_features.len(),
        whitelisted_intrinsics_count: genesis.whitelisted_intrinsics.len(),
        snapshot_sha256: file_sha256.to_string(),
        uncompressed_sha256: summary.uncompressed_sha256.to_string(),
        file_bytes,
        uncompressed_bytes: summary.uncompressed_bytes,
        total_rows: summary.total_rows_written,
    })
}

// Alcor Spring fork fixture, testnet/genesis.json.
#[cfg(test)]
pub(crate) const ALCOR_TESTNET_LEGACY_GENESIS_JSON: &str = r#"{
  "initial_timestamp": "2026-11-23T22:23:51.000",
  "initial_key": "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54",
  "initial_configuration": {
    "max_block_net_usage": 1048576, "target_block_net_usage_pct": 1000,
    "max_transaction_net_usage": 524288, "base_per_transaction_net_usage": 12,
    "net_usage_leeway": 500, "context_free_discount_net_usage_num": 20,
    "context_free_discount_net_usage_den": 100,
    "max_block_cpu_usage": 140000, "target_block_cpu_usage_pct": 1000,
    "max_transaction_cpu_usage": 105000, "min_transaction_cpu_usage": 100,
    "max_transaction_lifetime": 3600, "deferred_trx_expiration_window": 600,
    "max_transaction_delay": 3888000, "max_inline_action_size": 524288,
    "max_inline_action_depth": 4, "max_authority_depth": 6
  }
}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_chain::ChainController;
    use antelope_crypto::{
        PrivateKey, bls_public_key_from_secret, bls_public_key_to_str, bls_secret_key_from_seed,
        format_ecdsa_public_key,
    };
    use antelope_primitives::{ForkExtensions, IdentitySpec, NetworkSpec, TimingSpec};
    use antelope_snapshot::{SnapshotSource, SnapshotVersion};
    use antelope_state::SnapshotInput;

    use crate::bootstrap::{SnapshotBootstrapOptions, load_snapshot_bootstrap_with_options};

    #[test]
    fn legacy_checkpoint_resumes_exact_finalized_state_and_replays_reversible_tail() -> Result<()> {
        use antelope_state::{DurabilityMode, MdbxBackend, RedbBackend};
        let dir = tempfile::tempdir()?;
        check_legacy_restart(|| {
            RedbBackend::open_or_create(dir.path().join("legacy.redb"), DurabilityMode::Durable)
        })?;
        check_legacy_restart(|| {
            MdbxBackend::open_or_create(dir.path().join("legacy.mdbx"), DurabilityMode::Durable)
        })
    }

    fn check_legacy_restart<B: FinalizedBackend>(
        backend: impl Fn() -> std::result::Result<B, antelope_state::StateError>,
    ) -> Result<()> {
        use antelope_chain::{
            exec::{ExecutionTier, LegacyBlockExecutor},
            legacy_dpos::LegacyReplayState,
        };
        use antelope_primitives::{FcDecode, FcReader, SignedBlock};

        // Different timing and genesis extensions from the public 500 ms checkpoint fixture.
        let spec = ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml"))?;
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None)?;
        let mut source = ChainState::new_in_memory(ReversibleLimits::default());
        seed_legacy_genesis_chain_state(&mut source, &spec, &genesis)?;
        let mut replay = LegacyReplayState::from_genesis(
            spec.clone(),
            genesis.header.timestamp,
            genesis.spring_genesis.initial_key.clone(),
        )?;
        let mut executor = LegacyBlockExecutor::new(
            ExecutionTier::Wasmi,
            &FrontendWasmConfig::SPRING_DEFAULT,
            None,
        )?;
        let mut reader = FcReader::new(include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
        ));
        let mut blocks = Vec::new();
        while reader.remaining() != 0 {
            blocks.push(SignedBlock::fc_decode(&mut reader)?);
        }
        for block in &blocks[1..=15] {
            replay = replay.apply_block(&mut source, &mut executor, block)?;
        }
        // Take a portable snapshot at the finalized parent, not the current reversible tip.
        let anchor = replay.last_irreversible_block_num();
        assert_eq!(anchor, 15);
        source.commit_irreversible_with_sync(anchor, true)?;
        source.pop_reversible_block()?;
        let mut image = Vec::new();
        source.export_to_v8_snapshot_writer(&mut image)?;
        let open = || -> Result<_> {
            Ok(ChainState::with_backend(
                backend()?,
                ReversibleLimits::default(),
            ))
        };
        {
            let mut db = open()?;
            db.load_from_v8_snapshot(SnapshotInput::Bytes(&image))?;
            let mut other = spec.clone();
            other.network.chain_id.0[0] ^= 1;
            assert!(LegacyReplayState::from_chain_state(other, &mut db).is_err());
            let mut head = LegacyReplayState::from_chain_state(spec.clone(), &mut db)?;
            assert_eq!(head.block_id(), blocks[14].block_id()?);
            for block in &blocks[15..] {
                head = head.apply_block(&mut db, &mut executor, block)?;
            }
            db.commit_irreversible_with_sync(head.last_irreversible_block_num(), true)?;
            assert_eq!(db.get_checkpoint()?.unwrap().block_num, 33);
            assert_eq!(db.get_finalized_checkpoint_v2()?.unwrap().block_num, 32);
        }
        let mut db = open()?;
        let restored = LegacyReplayState::from_chain_state(spec.clone(), &mut db)?;
        assert_eq!(restored.block_id(), blocks[31].block_id()?);
        assert_eq!(db.committed_lib_block_num(), 32);
        assert_eq!(restored.last_irreversible_block_num(), 31);
        let mut forged = blocks[32].clone();
        forged.signed_header.producer_signature =
            blocks[31].signed_header.producer_signature.clone();
        assert!(
            restored
                .apply_block(&mut db, &mut executor, &forged)
                .is_err()
        );
        assert_eq!(db.get_checkpoint()?.unwrap().block_num, 32);
        let head = restored.apply_block(&mut db, &mut executor, &blocks[32])?;
        assert_eq!(head.block_id(), blocks[32].block_id()?);

        // Keep finalizing through IF genesis. No older legacy checkpoint may be
        // offered for restart over the newer transition database.
        let mut reader = FcReader::new(include_bytes!(
            "../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
        ));
        let mut transition = head;
        while !transition.is_ready_for_savanna() {
            let block = SignedBlock::fc_decode(&mut reader)?;
            transition = transition.apply_block(&mut db, &mut executor, &block)?;
        }
        db.commit_irreversible_with_sync(transition.last_irreversible_block_num(), true)?;
        drop(db);
        let mut db = open()?;
        assert_eq!(db.get_finalized_checkpoint_v2()?.unwrap().block_num, 83);
        assert!(db.get_block_state_raw()?.is_none());
        assert!(LegacyReplayState::from_chain_state(spec, &mut db).is_err());
        Ok(())
    }

    fn test_spec() -> ChainSpec {
        ChainSpec {
            network: NetworkSpec {
                name: "test-savanna".to_owned(),
                chain_id: Checksum256([0x11; 32]),
            },
            timing: TimingSpec::ANTELOPE_500MS,
            identity: IdentitySpec {
                system_account: Name::from_str("eosio").unwrap(),
                system_account_prefix: "eosio.".to_owned(),
                default_key_prefix: "EOS".to_owned(),
            },
            extensions: ForkExtensions::default(),
        }
    }

    #[test]
    fn modern_crypto_v2_is_absent_from_shipped_specs_and_requires_explicit_genesis_opt_in() {
        let v2 = ProtocolFeature::ModernCryptoV2;
        for (toml, expected) in [
            (include_str!("../../../../specs/vaulta.toml"), 197),
            (include_str!("../../../../specs/telos.toml"), 197),
            (include_str!("../../../../specs/telos-testnet.toml"), 197),
            (include_str!("../../../../specs/jungle4.toml"), 197),
            (include_str!("../../../../specs/alcor-testnet.toml"), 198),
        ] {
            let spec = ChainSpec::from_toml_str(toml).unwrap();
            let (features, names, _) = resolve_activated_features(None, &spec).unwrap();
            assert_eq!(names.len(), expected);
            assert!(!features.contains(&v2.default_digest()));
            assert!(
                names
                    .iter()
                    .all(|name| antelope_host::lookup_modern_crypto_v2_intrinsic(name).is_none())
            );
        }
        let mut spec = test_spec();
        spec.extensions
            .custom_intrinsics
            .push("ed25519_point_add".to_owned());
        let (_, names, _) = resolve_activated_features(None, &spec).unwrap();
        assert!(names.iter().any(|s| s == "ed25519_point_add"));
        assert_eq!(names.len(), 198);

        for name in [v2.codename().to_owned(), v2.default_digest().to_string()] {
            let mut features: Vec<_> = ProtocolFeature::ALL
                .iter()
                .map(|f| f.codename().to_owned())
                .collect();
            features.push(name);
            let request = GenesisActivatedFeatures::Explicit(features);
            assert!(resolve_activated_features(Some(&request), &spec).is_err());
            let mut registered = spec.clone();
            registered
                .extensions
                .custom_features
                .push(antelope_chain::MODERN_CRYPTO_V2_CUSTOM_FEATURE.to_owned());
            assert_eq!(
                resolve_activated_features(None, &registered)
                    .unwrap()
                    .1
                    .len(),
                198
            );
            let (active, names, _) =
                resolve_activated_features(Some(&request), &registered).unwrap();
            assert!(active.contains(&v2.default_digest()));
            assert_eq!(names.len(), 204);
            for sig in &antelope_wasm_frontend::MODERN_CRYPTO_V2_HOST_SIGNATURES {
                assert_eq!(names.iter().filter(|n| n.as_str() == sig.name).count(), 1);
            }
        }
    }

    #[test]
    fn alcor_replays_genesis_through_first_savanna_qc() {
        use antelope_chain::{
            exec::{ExecutionTier, LegacyBlockExecutor},
            legacy_dpos::LegacyReplayState,
        };
        use antelope_primitives::{
            FcDecode, FcEncode, FcReader, QuorumCertificateExtension, SignedBlock, WireBlsSignature,
        };

        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml")).unwrap();
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None).unwrap();
        let blocks = [
            include_bytes!(
                "../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
            )
            .as_slice(),
            // FC-encoded signed blocks from Alcor's public get_block endpoint, preserving the
            // packed transaction and typed header/block extension bytes.
            include_bytes!(
                "../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
            )
            .as_slice(),
        ]
        .concat();
        let mut reader = FcReader::new(&blocks);
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        seed_legacy_genesis_chain_state(&mut state, &spec, &genesis).unwrap();
        let global = state.get_global_property().unwrap().unwrap();
        let resource_cfg = state.get_resource_limits_config().unwrap().unwrap();
        let limits = state.get_resource_limits_state().unwrap().unwrap();
        assert_eq!(global.configuration.max_block_cpu_usage, 140_000);
        assert_eq!(resource_cfg.cpu_limit_parameters.max, 200_000);
        assert_eq!(limits.virtual_cpu_limit, 200_000);
        let initial = SignedBlock::fc_decode(&mut reader).unwrap();
        let mut legacy = LegacyReplayState::from_genesis(
            spec.clone(),
            initial.signed_header.header.timestamp,
            genesis.spring_genesis.initial_key.clone(),
        )
        .unwrap();
        assert_eq!(legacy.block_id(), initial.block_id().unwrap());
        let mut executor = LegacyBlockExecutor::new(
            ExecutionTier::Wasmi,
            &FrontendWasmConfig::SPRING_DEFAULT,
            None,
        )
        .unwrap();
        for height in 2..=84 {
            let block = SignedBlock::fc_decode(&mut reader).unwrap();
            assert_eq!(block.block_num(), height);
            legacy = legacy
                .apply_block(&mut state, &mut executor, &block)
                .unwrap_or_else(|err| panic!("replaying Alcor #{height}: {err}"));
            state
                .commit_irreversible_with_sync(legacy.last_irreversible_block_num(), false)
                .unwrap();
            let (intrinsic, expected) = match height {
                14 => ("preactivate_feature", false),
                15 => ("preactivate_feature", true),
                72 => ("set_finalizers", false),
                73 => ("set_finalizers", true),
                _ => {
                    assert_eq!(legacy.is_ready_for_savanna(), height == 84);
                    continue;
                }
            };
            let protocol = state.get_protocol_state().unwrap().unwrap();
            assert_eq!(
                protocol
                    .whitelisted_intrinsics
                    .iter()
                    .any(|name| name == intrinsic),
                expected
            );
            if height == 72 {
                assert!(
                    protocol
                        .preactivated_protocol_features
                        .contains(ProtocolFeature::Savanna.default_digest().as_bytes())
                );
            }
        }
        assert_eq!(state.committed_lib_block_num(), 83);
        let mut controller = SavannaChainController::from_legacy_transition(
            state,
            legacy.into_savanna().unwrap(),
            ExecutionTier::Wasmi,
        )
        .unwrap();
        assert_eq!(controller.head().block_num, 84);
        assert_eq!(
            controller
                .header_state()
                .active_finalizer_policy()
                .generation,
            1
        );
        for height in 85..=86 {
            let start = reader.position();
            let block = SignedBlock::fc_decode(&mut reader).unwrap();
            if height == 86 {
                // The QC lives in an unsigned block extension. Replace it with a well-formed
                // signature from a non-finalizer without changing the header or vote bitset.
                let mut bad = block.clone();
                let ext = bad
                    .block_extensions
                    .iter_mut()
                    .find(|ext| ext.kind == QuorumCertificateExtension::EXTENSION_ID)
                    .unwrap();
                let mut qc = QuorumCertificateExtension::from_fc_bytes(&ext.data).unwrap();
                let key = bls_secret_key_from_seed(b"Alcor replay test: not a finalizer").unwrap();
                let sig = antelope_crypto::bls_sign(&key, b"not the certified block").unwrap();
                qc.qc.active_policy_sig.sig = WireBlsSignature(sig.0);
                ext.data = qc.to_fc_bytes().unwrap();
                assert_eq!(bad.block_id().unwrap(), block.block_id().unwrap());
                assert!(matches!(
                    controller.apply_block(&bad.to_fc_bytes().unwrap()),
                    Err(antelope_chain::ChainError::Finality(
                        antelope_finality::FinalityError::InvalidQcSignature { block_num: 85 }
                    ))
                ));
                assert_eq!(controller.head().block_num, 85);
            }
            let result = controller
                .apply_block(&blocks[start..reader.position()])
                .unwrap();
            assert_eq!(result.block_num, height);
            assert_eq!(result.block_id, block.block_id().unwrap());
            if height == 85 {
                // Independently replayed by Spring v1.2.2-alcor-testnet.5.
                let limits = controller
                    .state()
                    .get_resource_limits_state()
                    .unwrap()
                    .unwrap();
                assert_eq!(limits.virtual_cpu_limit, 217_493);
                assert_eq!(limits.virtual_net_limit, 1_140_464);
            }
        }
        assert_eq!(
            controller.head().block_id.to_string(),
            "000000567be185fa3659a7eb779d17b92158a1bc71b7e40b14c227033e0a625c",
        );
        let claim = controller.header_state().latest_qc_claim();
        assert_eq!(claim.block_num, 85);
        assert!(claim.is_strong);
    }

    #[test]
    fn alcor_testnet_legacy_genesis_matches_spring() {
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml")).unwrap();
        let state = resolve_legacy_spring_genesis(
            ALCOR_TESTNET_LEGACY_GENESIS_JSON,
            &spec,
            Some(spec.network.chain_id),
        )
        .unwrap();

        assert_eq!(
            state.chain_id.to_string(),
            "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb"
        );
        assert_eq!(
            state.genesis_block_id.to_string(),
            "00000001bc199f3ff4b5441ff3580bc50a1cbb4dc6db6677bbab237bbad8aa24"
        );
        assert_eq!(
            state.pending_schedule_hash.to_string(),
            "4e08796a5e3f81e9900cf4a9f55987a6a299a0fefddad840144a69091349e13f"
        );
        assert_eq!(
            state.header,
            BlockHeader {
                timestamp: BlockSlot::new(298_915_155),
                action_mroot: state.chain_id,
                ..BlockHeader::default()
            }
        );
        assert_eq!(state.header.block_num(), GENESIS_BLOCK_NUM);
        assert!(state.activated_protocol_features.is_empty());
        assert_eq!(state.initial_schedule.version, 0);
        assert_eq!(state.initial_schedule.producers.len(), 1);
        let [system, null, prods] = state.accounts;
        assert_eq!(system.name, well_known_name("eosio"));
        assert_eq!(null.name, well_known_name("eosio.null"));
        assert_eq!(prods.name, well_known_name("eosio.prods"));
        assert!(system.privileged);
        assert!(!null.privileged && !prods.privileged);
        let producer = &state.initial_schedule.producers[0];
        let BlockSigningAuthority::V0(authority) = &producer.authority;
        assert_eq!(producer.producer_name, system.name);
        assert_eq!(authority.threshold, 1);
        assert_eq!(authority.keys[0].key, state.spring_genesis.initial_key);
        assert_eq!(authority.keys[0].weight, 1);
        for permission in &system.permissions {
            assert_eq!(permission.authority.threshold, 1);
            assert_eq!(permission.authority.keys, authority.keys);
        }
        for permission in null.permissions.iter().chain(&prods.permissions[..1]) {
            assert_eq!(permission.authority.threshold, 1);
            assert!(permission.authority.keys.is_empty());
            assert!(permission.authority.accounts.is_empty());
            assert!(permission.authority.waits.is_empty());
        }
        let names = ["owner", "active", "prod.major", "prod.minor"];
        for (index, permission) in prods.permissions.iter().enumerate() {
            assert_eq!(permission.name, well_known_name(names[index]));
            assert_eq!(
                permission.parent,
                index
                    .checked_sub(1)
                    .map(|parent| well_known_name(names[parent]))
            );
        }
        assert_eq!(prods.permissions.len(), names.len());
        for permission in &prods.permissions[1..] {
            assert_eq!(permission.authority.threshold, 1);
            assert_eq!(permission.authority.accounts.len(), 1);
            assert_eq!(
                permission.authority.accounts[0].permission.actor,
                system.name
            );
            assert_eq!(
                permission.authority.accounts[0].permission.permission,
                well_known_name("active")
            );
            assert_eq!(permission.authority.accounts[0].weight, 1);
        }
    }

    #[test]
    fn legacy_genesis_rejects_chain_id_mismatches() {
        let mut spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml")).unwrap();
        let wrong = Checksum256::from_bytes([0xaa; 32]);
        let err =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, Some(wrong))
                .unwrap_err();
        assert!(err.to_string().contains("explicit --chain-id"));
        let correct = spec.network.chain_id;
        spec.network.chain_id = wrong;
        let err =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, Some(correct))
                .unwrap_err();
        assert!(err.to_string().contains("spec.chain_id"));
        assert!(err.to_string().contains(&correct.to_string()));
    }

    #[test]
    fn legacy_genesis_rejects_malformed_standard_fields() {
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml")).unwrap();
        let source: serde_json::Value =
            serde_json::from_str(ALCOR_TESTNET_LEGACY_GENESIS_JSON).unwrap();
        for field in ["initial_timestamp", "initial_key", "initial_configuration"] {
            let mut doc = source.clone();
            doc.as_object_mut().unwrap().remove(field);
            let err = resolve_legacy_spring_genesis(&doc.to_string(), &spec, None).unwrap_err();
            assert!(format!("{err:#}").contains(&format!("missing field `{field}`")));
        }
        for (field, value) in [
            (
                "initial_timestamp",
                serde_json::json!("2026-02-30T00:00:00"),
            ),
            ("initial_key", serde_json::json!("EOSinvalid")),
            ("initial_configuration", serde_json::json!([])),
            (
                "initial_configuration",
                serde_json::json!({"max_authority_depth": 0}),
            ),
        ] {
            let mut doc = source.clone();
            doc[field] = value;
            let err = resolve_legacy_spring_genesis(&doc.to_string(), &spec, None).unwrap_err();
            assert!(format!("{err:#}").contains(field), "{err:#}");
        }
    }

    fn det_k1(seed: u8) -> (PrivateKey, String) {
        let sk = PrivateKey::from_k1_bytes([seed; 32]).unwrap();
        let pk = format_ecdsa_public_key(&sk.public_key()).unwrap();
        (sk, pk)
    }

    fn det_bls(seed: u8) -> String {
        let sk = bls_secret_key_from_seed(&[seed; 32]).unwrap();
        let pk = bls_public_key_from_secret(&sk).unwrap();
        bls_public_key_to_str(&pk)
    }

    #[test]
    fn iso8601_timestamp_parser_exact_utc_microseconds() {
        assert_eq!(
            parse_iso8601_to_us("2000-01-01T00:00:00.000").unwrap(),
            946_684_800_000_000
        );
        assert_eq!(
            parse_iso8601_to_us("2000-01-01T00:00:00.500Z").unwrap(),
            946_684_800_500_000
        );
        assert_eq!(
            parse_iso8601_to_us("2024-02-29T23:59:59.123456Z").unwrap(),
            parse_iso8601_to_us("2024-02-29T23:59:59.123456+00:00").unwrap()
        );
        assert_eq!(
            parse_iso8601_to_us("2026-12-10T00:00:00").unwrap(),
            parse_iso8601_to_us("2026-12-10T00:00:00.000Z").unwrap()
        );
        // Non-leap Feb 29 rejected.
        assert!(parse_iso8601_to_us("2025-02-29T00:00:00.000").is_err());
        // >6 fractional digits rejected.
        assert!(parse_iso8601_to_us("2026-12-10T00:00:00.1234567").is_err());
    }

    #[test]
    fn canonical_chain_id_matches_spring_and_ignores_savanna_section() {
        let spec = test_spec();
        let (sk, pk_str) = det_k1(0x42);
        let bls_a = det_bls(0x11);
        let bls_b = det_bls(0x22);
        let bls_c = det_bls(0x33);

        let expected_spring = SpringGenesisState {
            initial_timestamp_us: parse_iso8601_to_us("2026-12-10T00:00:00.000").unwrap(),
            initial_key: sk.public_key(),
            initial_configuration: SpringChainConfigV0::default(),
        };
        let expected_chain_id = expected_spring.compute_chain_id().unwrap();

        let json_plain = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{pk_str}",
                "initial_configuration": {{
                    "max_block_net_usage": 1048576,
                    "target_block_net_usage_pct": 1000,
                    "max_transaction_net_usage": 524288,
                    "base_per_transaction_net_usage": 12,
                    "net_usage_leeway": 500,
                    "context_free_discount_net_usage_num": 20,
                    "context_free_discount_net_usage_den": 100,
                    "max_block_cpu_usage": 200000,
                    "target_block_cpu_usage_pct": 1000,
                    "max_transaction_cpu_usage": 150000,
                    "min_transaction_cpu_usage": 100,
                    "max_transaction_lifetime": 3600,
                    "deferred_trx_expiration_window": 600,
                    "max_transaction_delay": 3888000,
                    "max_inline_action_size": 524288,
                    "max_inline_action_depth": 4,
                    "max_authority_depth": 6
                }}
            }}"#
        );

        let json_with_savanna = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000Z",
                "initial_key": "{pk_str}",
                "savanna": {{
                    "initial_finalizers": [
                        {{ "description": "alpha", "weight": 2, "public_key": "{bls_a}" }},
                        {{ "description": "beta", "weight": 2, "public_key": "{bls_b}" }},
                        {{ "description": "gamma", "weight": 1, "public_key": "{bls_c}" }}
                    ],
                    "finalizer_threshold": 4,
                    "initial_producers": [
                        {{ "producer_name": "proda", "block_signing_key": "{pk_str}" }}
                    ],
                    "activated_features": ["PREACTIVATE_FEATURE", "SAVANNA"]
                }}
            }}"#
        );

        let resolved_plain =
            parse_and_resolve_genesis_str(&json_plain, &spec, std::slice::from_ref(&bls_a))
                .expect("resolve plain genesis with --finalizer-key");
        let resolved_savanna = parse_and_resolve_genesis_str(&json_with_savanna, &spec, &[])
            .expect("resolve genesis with savanna section");

        assert_eq!(resolved_plain.chain_id, expected_chain_id);
        assert_eq!(resolved_savanna.chain_id, expected_chain_id);
        assert_eq!(
            resolved_plain.spring_genesis_bytes,
            resolved_savanna.spring_genesis_bytes
        );
        assert_eq!(resolved_savanna.active_finalizer_policy.finalizers.len(), 3);
        assert_eq!(resolved_savanna.active_finalizer_policy.threshold, 4);
        assert_eq!(resolved_savanna.finalizer_total_weight(), 5);
        assert_eq!(resolved_plain.activated_protocol_features.len(), 23);
        assert_eq!(resolved_plain.whitelisted_intrinsics.len(), 197);
        assert_eq!(resolved_savanna.activated_protocol_features.len(), 2);
    }

    #[test]
    fn missing_finalizer_keys_fails_closed_with_actionable_error() {
        let spec = test_spec();
        let (_, pk_str) = det_k1(0x55);
        let json = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{pk_str}"
            }}"#
        );
        let err = parse_and_resolve_genesis_str(&json, &spec, &[])
            .expect_err("missing finalizers must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("savanna.initial_finalizers"), "got: {msg}");
        assert!(msg.contains("--finalizer-key"), "got: {msg}");
        assert!(msg.contains("keygen --type bls"), "got: {msg}");
    }

    #[test]
    fn cli_finalizer_key_override_replaces_json_finalizers() {
        let spec = test_spec();
        let (_, pk_str) = det_k1(0x56);
        let bls_json = det_bls(0x10);
        let bls_cli_1 = det_bls(0x20);
        let bls_cli_2 = det_bls(0x30);
        let bls_cli_3 = det_bls(0x40);
        let json = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{pk_str}",
                "savanna": {{
                    "initial_finalizers": [
                        {{ "description": "old", "weight": 1, "public_key": "{bls_json}" }}
                    ],
                    "finalizer_threshold": 1
                }}
            }}"#
        );
        let resolved = parse_and_resolve_genesis_str(
            &json,
            &spec,
            &[bls_cli_1.clone(), bls_cli_2.clone(), bls_cli_3.clone()],
        )
        .expect("cli override succeeds");
        assert_eq!(resolved.active_finalizer_policy.finalizers.len(), 3);
        assert_eq!(resolved.active_finalizer_policy.threshold, 3);
        assert_eq!(
            resolved.active_finalizer_policy.finalizers[0].description,
            "fin-0"
        );
        assert_eq!(
            bls_public_key_to_str(&resolved.active_finalizer_policy.finalizers[0].public_key),
            bls_cli_1
        );
    }

    #[test]
    fn v8_snapshot_roundtrips_through_snapshot_reader_bootstrap_and_chain_state() {
        let spec = test_spec();
        let (_, pk_str) = det_k1(0x77);
        let bls_pk = det_bls(0x88);
        let json = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{pk_str}",
                "savanna": {{
                    "initial_finalizers": [
                        {{ "description": "fin-0", "weight": 1, "public_key": "{bls_pk}" }}
                    ]
                }}
            }}"#
        );
        let resolved = parse_and_resolve_genesis_str(&json, &spec, &[]).unwrap();

        let tmp = tempfile::tempdir().unwrap();
        for fname in ["genesis.bin", "genesis.bin.gz"] {
            let out_path = tmp.path().join(fname);
            let report = write_genesis_v8_snapshot_atomic(&resolved, &out_path).unwrap();
            // Golden uncompressed v8 bytes (includes Spring reserved permission ID 0,
            // `prod.major` / `prod.minor`, RAM of the genesis accounts and canonical sorted
            // `whitelisted_intrinsics`; Issue #203).
            assert_eq!(
                report.uncompressed_sha256,
                "8493f8872eb61ee7f954a46acf324513fddfefef970ab27da6c94dde41543611"
            );
            assert_eq!(report.genesis_block_num, 1);
            assert_eq!(report.chain_id, resolved.chain_id.to_string());
            assert_eq!(report.finalizer_count, 1);
            assert_eq!(report.finalizer_threshold, 1);
            assert_eq!(report.activated_features_count, 23);
            assert_eq!(report.whitelisted_intrinsics_count, 197);

            // 1. Verify `antelope-snapshot` reader decodes header & sections.
            let mut frame_reader = antelope_snapshot::stream::SnapshotFrameReader::open(
                SnapshotSource::Path(&out_path),
                false,
            )
            .unwrap();
            assert_eq!(frame_reader.version(), SnapshotVersion::V8);
            let mut section_count = 0usize;
            while let Some(frame) = frame_reader.next_section().unwrap() {
                frame_reader
                    .section_stream(&frame)
                    .skip_remaining()
                    .unwrap();
                section_count += 1;
            }
            assert_eq!(section_count, 24); // 24 sections after chain_snapshot_header = 25 total

            // 2. Verify `bootstrap::load_snapshot_bootstrap_with_options` with pinned SHA-256 + chain_id.
            let pinned_sha: Checksum256 = report.snapshot_sha256.parse().unwrap();
            let loaded = load_snapshot_bootstrap_with_options(
                &out_path,
                &SnapshotBootstrapOptions {
                    allow_insecure_http: false,
                    expected_sha256: Some(pinned_sha),
                    expected_chain_id: Some(resolved.chain_id),
                },
            )
            .unwrap();
            assert_eq!(loaded.snapshot_version, SnapshotVersion::V8);
            assert_eq!(loaded.state.block_num(), 1);
            assert_eq!(loaded.state.block_id(), resolved.genesis_block_id());
            assert_eq!(loaded.snapshot_chain_id, Some(resolved.chain_id));

            // 3. Verify `ChainState::load_from_v8_snapshot` + `SavannaChainController`.
            let mut imported = ChainState::new_in_memory(ReversibleLimits::default());
            let load_summary = imported
                .load_from_v8_snapshot(SnapshotInput::Path(&out_path))
                .unwrap();
            assert_eq!(load_summary.version, 8);
            assert_eq!(load_summary.head_block_num, Some(1));
            let eosio_acct = imported
                .get_account(Name::from_str("eosio").unwrap().as_u64())
                .unwrap()
                .expect("eosio account seeded");
            assert_eq!(eosio_acct.creation_date, resolved.genesis_slot.as_u32());
            let eosio_meta = imported
                .get_account_metadata(Name::from_str("eosio").unwrap().as_u64())
                .unwrap()
                .expect("eosio metadata seeded");
            assert_eq!(
                eosio_meta.flags & ACCOUNT_FLAG_PRIVILEGED,
                ACCOUNT_FLAG_PRIVILEGED
            );

            let mut run_spec = spec.clone();
            run_spec.network.chain_id = resolved.chain_id;
            let ctrl = SavannaChainController::from_chain_state(run_spec, imported).unwrap();
            assert_eq!(ctrl.head().block_num, 1);
            assert_eq!(ctrl.head().block_id, resolved.genesis_block_id());
            assert_eq!(ctrl.chain_id(), resolved.chain_id);
        }
    }

    /// A Savanna genesis with `producer1` to `producer4`, and the legacy genesis of the same file.
    fn savanna_and_legacy_genesis() -> (ResolvedGenesis, LegacySpringGenesisState) {
        let producers = (1..=4u8)
            .map(|i| {
                format!(
                    r#"{{ "producer_name": "producer{i}", "block_signing_key": "{}" }}"#,
                    det_k1(i).1
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let json = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{}",
                "savanna": {{
                    "initial_finalizers": [
                        {{ "description": "fin-0", "weight": 1, "public_key": "{}" }}
                    ],
                    "initial_producers": [{producers}]
                }}
            }}"#,
            det_k1(0x77).1,
            det_bls(0x88)
        );
        let resolved = parse_and_resolve_genesis_str(&json, &test_spec(), &[]).unwrap();
        let legacy = build_legacy_spring_genesis_state(
            resolved.spring_genesis.clone(),
            resolved.chain_id,
            resolved.genesis_slot,
            &resolved.spec.identity,
        )
        .unwrap();
        (resolved, legacy)
    }

    /// Spring's `update_producers_authority` looks up `active`, `prod.major` and `prod.minor` of
    /// `eosio.prods` on every block and fails if one is missing.
    #[test]
    fn savanna_genesis_has_every_permission_of_the_legacy_genesis() {
        let (resolved, legacy) = savanna_and_legacy_genesis();
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        seed_genesis_chain_state(&mut state, &resolved).unwrap();
        for account in &legacy.accounts {
            for permission in &account.permissions {
                let row = antelope_chain::get_chain_permission(
                    &state,
                    account.name.as_u64(),
                    permission.name.as_u64(),
                )
                .unwrap()
                .unwrap_or_else(|| panic!("{}@{} is missing", account.name, permission.name));
                assert_eq!(row.parent, permission.parent.map_or(0, Name::as_u64));
            }
        }

        // The authorities are already those of the first block after genesis: thresholds 3, 3, 2.
        let prods = well_known_name("eosio.prods");
        let rows = |state: &ChainState<_>| {
            ["active", "prod.major", "prod.minor"].map(|name| {
                antelope_chain::get_chain_permission(
                    state,
                    prods.as_u64(),
                    well_known_name(name).as_u64(),
                )
                .unwrap()
                .unwrap()
            })
        };
        let seeded = rows(&state);
        assert_eq!(seeded.each_ref().map(|row| row.auth.threshold), [3, 3, 2]);
        antelope_chain::update_producers_authority_for(
            &mut state,
            prods,
            &resolved.initial_producers,
        )
        .unwrap();
        assert_eq!(rows(&state), seeded);
    }

    /// With no RAM in use, an account could not replace an authority by one that needs less.
    #[test]
    fn savanna_genesis_charges_ram_like_the_legacy_genesis() {
        let (resolved, legacy) = savanna_and_legacy_genesis();
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        seed_genesis_chain_state(&mut state, &resolved).unwrap();
        let mut spec = resolved.spec.clone();
        spec.network.chain_id = resolved.chain_id;
        let mut legacy_state = ChainState::new_in_memory(ReversibleLimits::default());
        seed_legacy_genesis_chain_state(&mut legacy_state, &spec, &legacy).unwrap();

        let ram = |state: &ChainState<_>, name: &str| {
            state
                .get_resource_usage(well_known_name(name).as_u64())
                .unwrap()
                .unwrap()
                .ram_usage
        };
        // 2048 for the account, 288 for each permission and 50 for each K1 key.
        assert_eq!(ram(&legacy_state, "eosio"), 2_724);
        assert_eq!(ram(&state, "eosio"), 2_724);
        assert_eq!(ram(&state, "producer1"), 2_724);
        assert_eq!(ram(&legacy_state, "eosio.null"), 2_624);
        assert_eq!(ram(&state, "eosio.null"), 2_624);
    }

    #[test]
    fn rejects_zst_export_extension_and_invalid_activated_features() {
        let spec = test_spec();
        let (_, pk_str) = det_k1(0x99);
        let bls_pk = det_bls(0xaa);
        let bad_features = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{pk_str}",
                "savanna": {{
                    "initial_finalizers": [{{ "public_key": "{bls_pk}" }}],
                    "activated_features": ["PREACTIVATE_FEATURE"]
                }}
            }}"#
        );
        assert!(parse_and_resolve_genesis_str(&bad_features, &spec, &[]).is_err());

        let ok_json = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{pk_str}",
                "savanna": {{
                    "initial_finalizers": [{{ "public_key": "{bls_pk}" }}]
                }}
            }}"#
        );
        let resolved = parse_and_resolve_genesis_str(&ok_json, &spec, &[]).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        assert!(
            write_genesis_v8_snapshot_atomic(&resolved, &tmp.path().join("g.bin.zst")).is_err()
        );
    }

    #[test]
    fn reserved_null_and_prods_owner_authorities_are_strictly_unsatisfiable() {
        let spec = test_spec();
        let (init_key, pk_str) = det_k1(0x21);
        let bls_pk = det_bls(0x22);
        let json = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{pk_str}",
                "savanna": {{
                    "initial_finalizers": [{{ "public_key": "{bls_pk}" }}]
                }}
            }}"#
        );
        let resolved = parse_and_resolve_genesis_str(&json, &spec, &[]).unwrap();
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        seed_genesis_chain_state(&mut state, &resolved).unwrap();

        let lookup = antelope_chain::StatePermissionLookup(&state);
        let empty_keys = BTreeSet::new();
        let empty_perms = BTreeSet::new();
        let mut empty_checker =
            antelope_chain::AuthorityChecker::new(&lookup, 6, &empty_keys, &empty_perms, 0);

        for (acct, perm) in [
            ("eosio.prods", "owner"),
            ("eosio.null", "owner"),
            ("eosio.null", "active"),
            ("eosio", "owner"),
            ("eosio", "active"),
            ("eosio.prods", "active"),
        ] {
            let level = PermissionLevel {
                actor: Name::from_str(acct).unwrap(),
                permission: Name::from_str(perm).unwrap(),
            };
            assert!(
                !empty_checker.satisfied_permission(level),
                "empty signatures must NEVER satisfy {acct}@{perm}"
            );
        }

        // Even with the system initial key provided, `eosio.prods@owner` and `eosio.null@*`
        // must remain strictly unsatisfiable (matching Spring `create_native_account`).
        let mut with_init_key = BTreeSet::new();
        with_init_key.insert(init_key.public_key());
        let mut key_checker =
            antelope_chain::AuthorityChecker::new(&lookup, 6, &with_init_key, &empty_perms, 0);
        for (acct, perm) in [
            ("eosio.prods", "owner"),
            ("eosio.null", "owner"),
            ("eosio.null", "active"),
        ] {
            let level = PermissionLevel {
                actor: Name::from_str(acct).unwrap(),
                permission: Name::from_str(perm).unwrap(),
            };
            assert!(
                !key_checker.satisfied_permission(level),
                "system key must NOT satisfy unsatisfiable {acct}@{perm}"
            );
        }
        assert!(key_checker.satisfied_permission(PermissionLevel {
            actor: Name::from_str("eosio").unwrap(),
            permission: Name::from_str("owner").unwrap(),
        }));
        assert!(key_checker.satisfied_permission(PermissionLevel {
            actor: Name::from_str("eosio").unwrap(),
            permission: Name::from_str("active").unwrap(),
        }));
        assert!(key_checker.satisfied_permission(PermissionLevel {
            actor: Name::from_str("eosio.prods").unwrap(),
            permission: Name::from_str("active").unwrap(),
        }));
    }

    #[test]
    fn rejects_wallet_only_em_ed_block_signing_keys_and_reserved_producer_names() {
        let mut alcor_spec = test_spec();
        alcor_spec.extensions.key_types = vec![
            "K1".into(),
            "R1".into(),
            "WA".into(),
            "BLS".into(),
            "EM".into(),
            "ED".into(),
        ];
        let (k1_key, k1_str) = det_k1(0x31);
        let k1_bytes = match k1_key.public_key() {
            WirePublicKey::K1(b) => b,
            _ => unreachable!(),
        };
        let bls_pk = det_bls(0x32);

        // 1. Direct defense-in-depth check: wallet-only `EM` / `ED` keys must never be accepted as
        // block-signing keys (even if string key parsers ever add `PUB_EM_` / `PUB_ED_` support).
        for (wallet_key, label) in [
            (WirePublicKey::Em(k1_bytes), "EM"),
            (WirePublicKey::Ed([0x42; 32]), "ED"),
            (WirePublicKey::Tr(k1_bytes), "TR"),
        ] {
            let err = validate_block_signing_key(&wallet_key, label).unwrap_err();
            assert!(
                err.to_string().contains("wallet-only key type"),
                "expected wallet-only error for {label}, got: {err}"
            );
        }
        // `K1` block-signing key is accepted.
        validate_block_signing_key(&WirePublicKey::K1(k1_bytes), "K1").unwrap();

        // 2. `PUB_EM_` / `PUB_ED_` strings fail closed in both `initial_key` and `initial_producers`.
        for wallet_pk in ["PUB_EM_dummy", "PUB_ED_dummy", "PUB_TR_dummy"] {
            let doc_default = format!(
                r#"{{
                    "initial_timestamp": "2026-12-10T00:00:00.000",
                    "initial_key": "{wallet_pk}",
                    "savanna": {{
                        "initial_finalizers": [{{ "public_key": "{bls_pk}" }}]
                    }}
                }}"#
            );
            assert!(parse_and_resolve_genesis_str(&doc_default, &alcor_spec, &[]).is_err());

            let doc_prod = format!(
                r#"{{
                    "initial_timestamp": "2026-12-10T00:00:00.000",
                    "initial_key": "{k1_str}",
                    "savanna": {{
                        "initial_finalizers": [{{ "public_key": "{bls_pk}" }}],
                        "initial_producers": [{{ "producer_name": "proda", "block_signing_key": "{wallet_pk}" }}]
                    }}
                }}"#
            );
            assert!(parse_and_resolve_genesis_str(&doc_prod, &alcor_spec, &[]).is_err());
        }

        // 3. Reserved system accounts (`eosio.prods` / `eosio.null`) rejected as initial producers.
        for reserved in ["eosio.prods", "eosio.null"] {
            let doc = format!(
                r#"{{
                    "initial_timestamp": "2026-12-10T00:00:00.000",
                    "initial_key": "{k1_str}",
                    "savanna": {{
                        "initial_finalizers": [{{ "public_key": "{bls_pk}" }}],
                        "initial_producers": [{{ "producer_name": "{reserved}", "block_signing_key": "{k1_str}" }}]
                    }}
                }}"#
            );
            let err = parse_and_resolve_genesis_str(&doc, &alcor_spec, &[]).unwrap_err();
            assert!(
                err.to_string().contains("reserved system account"),
                "expected reserved account error for {reserved}, got: {err}"
            );
        }
    }

    #[test]
    fn num_supported_key_types_covers_pq_key_tags_and_strict_iso8601_and_finalizer_overrides() {
        // 1. Strict ISO-8601 width/sign rejection.
        for bad_ts in [
            "+999-+1-+1T+0:+0:+0",
            "2026-1-01T00:00:00",
            "2026-01-1T00:00:00",
            "2026-01-01T0:00:00",
            "2026-01-01T00:+0:00",
            "-202-01-01T00:00:00",
        ] {
            assert!(
                parse_iso8601_to_us(bad_ts).is_err(),
                "must reject malformed ISO-8601 timestamp '{bad_ts}'"
            );
        }

        // 2. Empty / whitespace `--finalizer-key` override must fail closed.
        let spec = test_spec();
        let (_, k1_str) = det_k1(0x41);
        let bls_pk = det_bls(0x42);
        let doc = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{k1_str}",
                "savanna": {{
                    "initial_finalizers": [{{ "public_key": "{bls_pk}" }}]
                }}
            }}"#
        );
        for bad_override in [
            vec!["".to_owned()],
            vec!["   ".to_owned()],
            vec![bls_pk.clone(), "".to_owned()],
        ] {
            let err = parse_and_resolve_genesis_str(&doc, &spec, &bad_override).unwrap_err();
            assert!(
                err.to_string().contains("must not be empty"),
                "expected empty override error, got: {err}"
            );
        }

        // 3. `num_supported_key_types` covers all PQ key types (`MLDSA`..`FNDSA1024`).
        let cases: &[(&[&str], u32)] = &[
            (&["K1", "R1", "WA", "BLS"], 3),
            (&["K1", "R1", "WA", "BLS", "EM"], 4),
            (&["K1", "R1", "WA", "BLS", "EM", "ED"], 5),
            (&["K1", "R1", "WA", "BLS", "MLDSA"], 6),
            (&["K1", "R1", "WA", "BLS", "MLDSA", "LMS"], 7),
            (&["K1", "R1", "WA", "BLS", "MLDSA65"], 8),
            (&["K1", "R1", "WA", "BLS", "FNDSA512"], 9),
            (&["K1", "R1", "WA", "BLS", "FNDSA1024"], 10),
            (&["K1", "R1", "WA", "BLS", "TR"], 11),
        ];
        for &(key_types, expected_count) in cases {
            let mut pq_spec = test_spec();
            pq_spec.extensions.key_types = key_types.iter().map(|s| (*s).to_owned()).collect();
            let resolved = parse_and_resolve_genesis_str(&doc, &pq_spec, &[]).unwrap();
            assert_eq!(
                resolved.num_supported_key_types, expected_count,
                "key_types={key_types:?}"
            );
        }
    }

    const JUNGLE4_LEGACY_GENESIS_JSON: &str = r#"{
  "initial_timestamp": "2022-02-22T22:22:22",
  "initial_key": "EOS5UAjunGLeR6eBfbpU4CxGssxa9DKKjbPA4zrCuUpoJQwvdpACs",
  "initial_configuration": {
    "max_block_net_usage": 1048576,
    "target_block_net_usage_pct": 1000,
    "max_transaction_net_usage": 524287,
    "base_per_transaction_net_usage": 12,
    "net_usage_leeway": 500,
    "context_free_discount_net_usage_num": 20,
    "context_free_discount_net_usage_den": 100,
    "max_block_cpu_usage": 200000,
    "target_block_cpu_usage_pct": 10,
    "max_transaction_cpu_usage": 150000,
    "min_transaction_cpu_usage": 1,
    "max_transaction_lifetime": 3600,
    "deferred_trx_expiration_window": 600,
    "max_transaction_delay": 3888000,
    "max_inline_action_size": 524287,
    "max_inline_action_depth": 32,
    "max_authority_depth": 6,
    "max_ram_size": 68719476736
  }
}"#;

    #[test]
    fn jungle4_legacy_genesis_ignores_max_ram_size_and_matches_chain_id() {
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/jungle4.toml")).unwrap();
        let with_extra = resolve_legacy_spring_genesis(
            JUNGLE4_LEGACY_GENESIS_JSON,
            &spec,
            Some(spec.network.chain_id),
        )
        .expect("Jungle4 genesis.json with max_ram_size must parse cleanly");

        assert_eq!(
            with_extra.chain_id.to_string(),
            "73e4385a2708e6d7048834fbc1079f2fabb17b3c125b146af438971e90716c4d"
        );

        let mut without_extra_doc: serde_json::Value =
            serde_json::from_str(JUNGLE4_LEGACY_GENESIS_JSON).unwrap();
        without_extra_doc["initial_configuration"]
            .as_object_mut()
            .unwrap()
            .remove("max_ram_size");
        let without_extra =
            resolve_legacy_spring_genesis(&without_extra_doc.to_string(), &spec, None)
                .expect("Jungle4 genesis.json without max_ram_size must parse cleanly");

        assert_eq!(with_extra.chain_id, without_extra.chain_id);
        assert_eq!(with_extra.genesis_block_id, without_extra.genesis_block_id);
        assert_eq!(
            with_extra.spring_genesis.initial_configuration,
            without_extra.spring_genesis.initial_configuration
        );
    }

    #[test]
    fn legacy_genesis_ignores_unknown_top_level_fields_without_changing_chain_id() {
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/jungle4.toml")).unwrap();
        let baseline =
            resolve_legacy_spring_genesis(JUNGLE4_LEGACY_GENESIS_JSON, &spec, None).unwrap();

        let mut doc: serde_json::Value = serde_json::from_str(JUNGLE4_LEGACY_GENESIS_JSON).unwrap();
        doc["initial_chain_id"] =
            serde_json::json!("0000000000000000000000000000000000000000000000000000000000000000");
        doc["initial_configuration"]["max_generated_transaction_count"] = serde_json::json!(16);
        doc["initial_configuration"]["max_action_return_value_size"] = serde_json::json!(256);

        let resolved = resolve_legacy_spring_genesis(&doc.to_string(), &spec, None)
            .expect("legacy top-level and initial_configuration fields must be ignored");
        assert_eq!(resolved.chain_id, baseline.chain_id);
        assert_eq!(resolved.genesis_block_id, baseline.genesis_block_id);
        assert_eq!(
            resolved.spring_genesis.initial_configuration,
            baseline.spring_genesis.initial_configuration
        );
    }

    #[test]
    fn legacy_genesis_explicitly_rejects_savanna_section() {
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/jungle4.toml")).unwrap();
        for savanna_val in [serde_json::json!({}), serde_json::Value::Null] {
            let mut doc: serde_json::Value =
                serde_json::from_str(JUNGLE4_LEGACY_GENESIS_JSON).unwrap();
            doc["savanna"] = savanna_val;
            let err = resolve_legacy_spring_genesis(&doc.to_string(), &spec, None)
                .expect_err("resolve_legacy_spring_genesis must reject savanna section");
            assert!(
                err.to_string().contains("savanna"),
                "expected clear savanna rejection error, got: {err}"
            );
        }
    }

    #[test]
    fn savanna_genesis_rejects_unknown_top_level_and_savanna_fields_but_allows_legacy_config_fields()
     {
        let spec = test_spec();
        let (_, k1_str) = det_k1(0x61);
        let bls_pk = det_bls(0x62);

        let base_doc = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{k1_str}",
                "initial_configuration": {{
                    "max_block_net_usage": 1048576
                }},
                "savanna": {{
                    "initial_finalizers": [{{ "public_key": "{bls_pk}" }}]
                }}
            }}"#
        );
        let baseline = parse_and_resolve_genesis_str(&base_doc, &spec, &[]).unwrap();

        // Extra legacy fields inside initial_configuration are accepted and do not affect chain_id.
        let mut with_legacy_cfg: serde_json::Value = serde_json::from_str(&base_doc).unwrap();
        with_legacy_cfg["initial_configuration"]["max_ram_size"] =
            serde_json::json!(68_719_476_736u64);
        with_legacy_cfg["initial_configuration"]["max_action_return_value_size"] =
            serde_json::json!(256);
        let resolved =
            parse_and_resolve_genesis_str(&with_legacy_cfg.to_string(), &spec, &[]).unwrap();
        assert_eq!(resolved.chain_id, baseline.chain_id);
        assert_eq!(
            resolved.spring_genesis.initial_configuration,
            baseline.spring_genesis.initial_configuration
        );

        // Unknown top-level key in Savanna GenesisJson is still rejected.
        let mut bad_top: serde_json::Value = serde_json::from_str(&base_doc).unwrap();
        bad_top["unknown_top_level"] = serde_json::json!(true);
        let err = parse_and_resolve_genesis_str(&bad_top.to_string(), &spec, &[])
            .expect_err("Savanna GenesisJson must reject unknown top-level fields");
        assert!(
            format!("{err:#}").contains("unknown field `unknown_top_level`"),
            "unexpected error: {err:#}"
        );

        // Unknown field inside "savanna" is still rejected.
        let mut bad_savanna: serde_json::Value = serde_json::from_str(&base_doc).unwrap();
        bad_savanna["savanna"]["unknown_savanna_key"] = serde_json::json!(123);
        let err = parse_and_resolve_genesis_str(&bad_savanna.to_string(), &spec, &[])
            .expect_err("SavannaGenesisJson must reject unknown fields");
        assert!(
            format!("{err:#}").contains("unknown field `unknown_savanna_key`"),
            "unexpected error: {err:#}"
        );

        // Unknown field inside "savanna.initial_finalizers[0]" is still rejected.
        let mut bad_finalizer: serde_json::Value = serde_json::from_str(&base_doc).unwrap();
        bad_finalizer["savanna"]["initial_finalizers"][0]["typo_field"] = serde_json::json!("x");
        let err = parse_and_resolve_genesis_str(&bad_finalizer.to_string(), &spec, &[])
            .expect_err("GenesisFinalizerJson must reject unknown fields");
        assert!(
            format!("{err:#}").contains("unknown field `typo_field`"),
            "unexpected error: {err:#}"
        );
    }

    /// Issue #203: Savanna genesis v8 snapshots must emit Spring's reserved permission ID 0 first,
    /// followed by `<system_account>@owner` (ID 1, owning usage ID 0) and parent-before-child
    /// topological order for all remaining permissions (`authorization_manager.cpp:66-81`), and
    /// canonical sorted `std::set<std::string>` `whitelisted_intrinsics` in
    /// `protocol_state_object`.
    #[test]
    fn savanna_genesis_snapshot_matches_spring_v8_invariants() {
        use antelope_snapshot::stream::SnapshotFrameReader;
        use antelope_snapshot::{SnapshotSource, SnapshotVersion};
        use antelope_state::SnapshotInput;

        let alcor_spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/alcor-testnet.toml")).unwrap();
        let vaulta_spec =
            ChainSpec::from_toml_str(include_str!("../../../../specs/vaulta.toml")).unwrap();

        let (_, init_k1) = det_k1(0x90);
        let (_, p1_k1) = det_k1(0x91);
        let (_, p2_k1) = det_k1(0x92);
        let (_, p3_k1) = det_k1(0x93);
        let (_, p4_k1) = det_k1(0x94);
        let fin_keys = [det_bls(0xA1), det_bls(0xA2), det_bls(0xA3), det_bls(0xA4)];

        let genesis_json = format!(
            r#"{{
                "initial_timestamp": "2026-12-10T00:00:00.000",
                "initial_key": "{init_k1}",
                "savanna": {{
                    "activated_features": "all_spring",
                    "initial_producers": [
                        {{ "producer_name": "proda", "block_signing_key": "{p1_k1}" }},
                        {{ "producer_name": "prodb", "block_signing_key": "{p2_k1}" }},
                        {{ "producer_name": "prodc", "block_signing_key": "{p3_k1}" }},
                        {{ "producer_name": "prodd", "block_signing_key": "{p4_k1}" }}
                    ],
                    "initial_finalizers": [
                        {{ "description": "fin-1", "weight": 1, "public_key": "{f0}" }},
                        {{ "description": "fin-2", "weight": 1, "public_key": "{f1}" }},
                        {{ "description": "fin-3", "weight": 1, "public_key": "{f2}" }},
                        {{ "description": "fin-4", "weight": 1, "public_key": "{f3}" }}
                    ]
                }}
            }}"#,
            f0 = fin_keys[0],
            f1 = fin_keys[1],
            f2 = fin_keys[2],
            f3 = fin_keys[3],
        );

        for (label, spec) in [("alcor-testnet", alcor_spec), ("vaulta", vaulta_spec)] {
            let resolved = parse_and_resolve_genesis_str(&genesis_json, &spec, &[]).unwrap();
            let (raw_bytes, summary) = build_genesis_v8_snapshot_bytes(&resolved).unwrap();
            assert_eq!(summary.head_block_num, Some(1), "{label}");

            let mut frame_reader =
                SnapshotFrameReader::open(SnapshotSource::Bytes(&raw_bytes), false).unwrap();
            assert_eq!(frame_reader.version(), SnapshotVersion::V8, "{label}");

            let sys_acct = spec.identity.system_account.as_u64();
            let owner_name = well_known_name("owner").as_u64();

            let mut perm_rows = Vec::new();
            let mut saw_protocol_state = false;
            let mut section_count = 0usize;

            while let Some(frame) = frame_reader.next_section().unwrap() {
                section_count += 1;
                let mut stream = frame_reader.section_stream(&frame);
                match frame.name.as_str() {
                    "eosio::chain::permission_object" => {
                        for _ in 0..frame.rows {
                            perm_rows.push(stream.read_permission_row().unwrap());
                        }
                        assert_eq!(stream.remaining(), 0, "{label}: trailing permission bytes");
                    }
                    "eosio::chain::protocol_state_object" => {
                        saw_protocol_state = true;
                        let raw = stream.read_singleton_payload().unwrap();
                        let mut r = antelope_primitives::FcReader::new(&raw);
                        let activated: Vec<(Checksum256, u32)> =
                            antelope_primitives::FcDecode::fc_decode(&mut r).unwrap();
                        let _preactivated: Vec<Checksum256> =
                            antelope_primitives::FcDecode::fc_decode(&mut r).unwrap();
                        let whitelisted: Vec<String> =
                            antelope_primitives::FcDecode::fc_decode(&mut r).unwrap();
                        let _num_keys: u32 =
                            antelope_primitives::FcDecode::fc_decode(&mut r).unwrap();
                        assert_eq!(r.remaining(), 0, "{label}: trailing protocol_state bytes");
                        assert_eq!(
                            activated.len(),
                            ProtocolFeature::ALL.len(),
                            "{label}: expected all 23 standard Spring features"
                        );
                        assert!(
                            activated.iter().all(|(_, bn)| *bn == GENESIS_BLOCK_NUM),
                            "{label}: all genesis features activate at block #1"
                        );
                        assert!(
                            whitelisted.windows(2).all(|pair| pair[0] < pair[1]),
                            "{label}: whitelisted_intrinsics must be strictly sorted (std::set<std::string>)"
                        );
                    }
                    _ => {
                        stream.skip_remaining().unwrap();
                    }
                }
            }
            assert_eq!(
                section_count, 24,
                "{label}: expected 24 sections after header"
            );
            assert!(saw_protocol_state, "{label}: missing protocol_state_object");

            // 1 reserved permission + 2 permissions (owner, active) for each of the 7 accounts
            // (system_account, <prefix>prods, <prefix>null, proda..prodd) + `prod.major` and
            // `prod.minor` of <prefix>prods.
            assert_eq!(
                perm_rows.len(),
                1 + 7 * 2 + 2,
                "{label}: permission row count"
            );

            // Spring `authorization_manager.cpp:66-75` reserved permission 0 invariants.
            let p0 = &perm_rows[0];
            assert_eq!(p0.parent, 0, "{label}: reserved perm 0 parent");
            assert_eq!(p0.name, 0, "{label}: reserved perm 0 name");
            assert_eq!(p0.owner, 0, "{label}: reserved perm 0 owner");
            assert_eq!(p0.last_updated, 0, "{label}: reserved perm 0 last_updated");
            assert_eq!(
                p0.auth.threshold, 0,
                "{label}: reserved perm 0 auth threshold"
            );
            assert!(
                p0.auth.keys.is_empty(),
                "{label}: reserved perm 0 auth keys"
            );
            assert!(
                p0.auth.accounts.is_empty(),
                "{label}: reserved perm 0 auth accounts"
            );
            assert!(
                p0.auth.waits.is_empty(),
                "{label}: reserved perm 0 auth waits"
            );

            // Row 1 must be `<system_account>@owner` (Spring ID 1 -> permission_usage ID 0).
            let p1 = &perm_rows[1];
            assert_eq!(p1.owner, sys_acct, "{label}: row 1 owner");
            assert_eq!(p1.name, owner_name, "{label}: row 1 name");
            assert_eq!(p1.parent, 0, "{label}: row 1 parent");
            assert_eq!(p0.last_used, p1.last_used, "{label}: perm 0 usage alias");

            // Spring `authorization_manager.cpp:76-81`: every non-root parent must already exist
            // at id >= 1 (never id 0), with no duplicate `(owner, name)` pairs.
            let mut seen_ids = std::collections::HashMap::new();
            seen_ids.insert((p0.owner, p0.name), 0usize);
            for (idx, row) in perm_rows.iter().enumerate().skip(1) {
                if row.parent != 0 {
                    let parent_id = seen_ids.get(&(row.owner, row.parent)).copied().unwrap_or_else(
                        || {
                            panic!(
                                "{label}: permission ({}, {}) at id {idx} references parent {} not yet emitted",
                                Name::from_raw(row.owner),
                                Name::from_raw(row.name),
                                Name::from_raw(row.parent),
                            )
                        },
                    );
                    assert_ne!(
                        parent_id, 0,
                        "{label}: unexpected mapping to reserved permission 0"
                    );
                }
                assert!(
                    seen_ids.insert((row.owner, row.name), idx).is_none(),
                    "{label}: duplicate permission ({}, {})",
                    Name::from_raw(row.owner),
                    Name::from_raw(row.name),
                );
            }

            // Round-trip back into `ChainState` + `SavannaChainController` and verify re-export
            // stays byte-for-byte identical.
            let mut imported = ChainState::new_in_memory(ReversibleLimits::default());
            imported
                .load_from_v8_snapshot(SnapshotInput::Bytes(&raw_bytes))
                .unwrap();
            let mut reexported = Vec::new();
            imported
                .export_to_v8_snapshot_writer(&mut reexported)
                .unwrap();
            assert_eq!(
                reexported, raw_bytes,
                "{label}: round-trip re-export must stay byte-identical"
            );
            let tmp = tempfile::tempdir().unwrap();
            let seekable_path = tmp.path().join("seekable.bin");
            imported.export_to_v8_snapshot_file(&seekable_path).unwrap();
            assert_eq!(
                std::fs::read(&seekable_path).unwrap(),
                raw_bytes,
                "{label}: seekable and streaming v8 genesis exports must match byte-for-byte"
            );
            let mut spec_with_cid = spec.clone();
            spec_with_cid.network.chain_id = resolved.chain_id;
            let ctrl = SavannaChainController::from_chain_state(spec_with_cid, imported).unwrap();
            assert_eq!(ctrl.head().block_num, 1, "{label}");
        }
    }
}

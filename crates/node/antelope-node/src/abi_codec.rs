//! Bounded, cancellable `rs_abieos` ABI (de)serialization for the HTTP API (PRR-045 phase 1c).
//!
//! Spring runs every `binary_to_variant` / `variant_to_binary` of the chain API with a yield
//! function built from `abi-serializer-max-time-ms` (default `15`): the deadline is per call
//! (one table row, one action payload), and an overrun throws
//! `abi_serialization_deadline_exception` (`3015010`). Recursion past the maximum depth throws
//! `abi_recursion_depth_exception` (`3015011`).
//!
//! This module maps that onto `rs_abieos`:
//!
//! - [`codec_options`] builds the [`CodecOptions`] of every handle: the default
//!   [`CodecLimits`] (depth, output size, operation and fixed-array budgets) plus
//!   `max_duration_ms`, which `rs_abieos` also applies per call;
//! - [`bin_to_json_value`] / [`json_to_bin`] poll the request's cancel flag (set by the HTTP
//!   connection task once the request timed out), so a worker whose response was already
//!   replaced by a `408` stops decoding instead of running to completion;
//! - [`AbiCodecError::into_api_error`] maps a failure onto Spring's error codes;
//! - [`RequestAbis`] hands out parsed [`AbiHandle`]s for one request. Decoding takes
//!   `&mut AbiHandle`, so handles cannot be shared between threads: they live in a small
//!   per-thread LRU pool ([`THREAD_ABI_POOL_ENTRIES`] entries) keyed by account and ABI digest,
//!   checked out for the request and returned when it ends. A `setabi` (or a fork switch)
//!   changes the digest, so a stale ABI is never used.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use antelope_crypto::{alcor_strings, sha256};
use antelope_primitives::{Checksum256, Name, TimingSpec};
use rs_abieos::{
    AbiHandle, Abieos, BlockTimestampConfig, CodecLimits, CodecOptions, ExtendedKeyEncoding,
    ExtendedKeyType, KeyFormatConfig,
};
use serde::Deserialize;
use serde_json::{Number, Value};

use crate::http_api::{ApiError, SpringRpcError};

/// Parsed ABIs kept per worker thread between requests. Small on purpose: the cache is
/// multiplied by the number of HTTP worker threads, and idle workers exit (dropping it).
pub(crate) const THREAD_ABI_POOL_ENTRIES: usize = 16;

/// Standard Antelope/EOSIO chain timing (`500 ms` slots, epoch `2000-01-01T00:00:00.000Z`).
pub(crate) const DEFAULT_CHAIN_TIMING: TimingSpec = TimingSpec {
    block_interval_ms: 500,
    epoch_ms: 946_684_800_000,
    blocks_per_round: 12,
};

/// Spring `fc::json::output_formatting::stringify_large_ints_and_doubles` 32-bit threshold
/// (`libraries/libfc/src/io/json.cpp`): `int64` / `uint64` values with magnitude `> 0xffffffff`
/// are serialized as quoted decimal strings; smaller values stay JSON numbers.
const SPRING_JSON_MAX_NUM_U64: u64 = 0xffff_ffff;
const SPRING_JSON_MAX_NUM_I64: i64 = 0xffff_ffff;

/// Maximum schema-walk recursion depth during Spring JSON normalization (matches
/// [`CodecLimits::DEFAULT_MAX_RECURSION_DEPTH`]).
const MAX_NORMALIZE_DEPTH: usize = CodecLimits::DEFAULT_MAX_RECURSION_DEPTH;

/// Key format matching Spring 1.2.2 (`libraries/libfc/src/crypto/public_key.cpp`):
/// K1 public keys format with the legacy `"EOS"` prefix while R1/WA use `PUB_R1_`/`PUB_WA_`
/// and the extended `EM`/`ED`/`TR` wallet variants are recognized.
#[must_use]
pub(crate) fn spring_key_format_config() -> KeyFormatConfig {
    KeyFormatConfig::alcor_testnet()
        .with_extended_type(tron_key_type())
        .with_emit_legacy_k1(true)
}

/// `TR` (Tron / TronLink secp256k1) key and signature variant (`index = 10`), in the same
/// hex form as `EM`: `PUB_TR_0x` + compressed point, `SIG_TR_0x` + `r || s || v`.
fn tron_key_type() -> ExtendedKeyType {
    ExtendedKeyType {
        variant_index: 10,
        tag: "TR".into(),
        public_key_len: Some(33),
        private_key_len: Some(32),
        signature_len: Some(65),
        encoding: ExtendedKeyEncoding::Hex {
            emit_0x_prefix: true,
        },
    }
}

/// The `EM`-form key prefixes: hex of a secp256k1 point, uncompressed when printed.
const HEX_K1_WALLET_KEY_PREFIXES: [&str; 2] = ["PUB_EM_", "PUB_TR_"];

fn split_hex_k1_wallet_key(key: &str) -> Option<(&'static str, &str)> {
    HEX_K1_WALLET_KEY_PREFIXES
        .iter()
        .find_map(|prefix| key.strip_prefix(prefix).map(|body| (*prefix, body)))
}

/// [`CodecOptions`] for API (de)serialization using the default chain timing (2000-01-01 / 500 ms).
#[must_use]
pub(crate) fn codec_options(max_time_ms: Option<u64>) -> CodecOptions {
    codec_options_with_timing(max_time_ms, DEFAULT_CHAIN_TIMING)
}

/// [`CodecOptions`] for API (de)serialization: the active chain's [`TimingSpec`]
/// (`block_timestamp_type`), Spring 1.2.2 key formatting, and the default `rs_abieos` limits
/// plus Spring's per-call `abi-serializer-max-time-ms` deadline (`None` = no deadline).
#[must_use]
pub(crate) fn codec_options_with_timing(
    max_time_ms: Option<u64>,
    timing: TimingSpec,
) -> CodecOptions {
    CodecOptions::default()
        .with_block_timestamp(BlockTimestampConfig::new(
            timing.block_interval_ms,
            timing.epoch_ms,
        ))
        .with_keys(spring_key_format_config())
        .with_limits(CodecLimits::default().with_max_duration_ms(max_time_ms))
}

/// Formats a signed 64-bit integer with Spring 1.2.2's `stringify_large_ints_and_doubles` rule:
/// JSON number when `|v| <= 0xffffffff`, quoted decimal string otherwise.
#[must_use]
pub(crate) fn spring_i64_json(v: i64) -> Value {
    if (-SPRING_JSON_MAX_NUM_I64..=SPRING_JSON_MAX_NUM_I64).contains(&v) {
        Value::Number(Number::from(v))
    } else {
        Value::String(v.to_string())
    }
}

/// Formats an unsigned 64-bit integer with Spring 1.2.2's `stringify_large_ints_and_doubles` rule:
/// JSON number when `v <= 0xffffffff`, quoted decimal string otherwise.
#[must_use]
pub(crate) fn spring_u64_json(v: u64) -> Value {
    if v <= SPRING_JSON_MAX_NUM_U64 {
        Value::Number(Number::from(v))
    } else {
        Value::String(v.to_string())
    }
}

/// Formats a finite `f64` with Spring 1.2.2's `fc::variant::as_string()` (`s_fc_to_string`:
/// `std::setprecision(digits10 + 2) << std::fixed`, i.e., 17 fixed fractional digits).
#[must_use]
pub(crate) fn spring_f64_json(v: f64) -> Value {
    Value::String(antelope_chain::format_spring_f64(v))
}

/// Strips trailing ABI type modifiers (`$`, `?`, `[]`, `[N]`) to inspect the base type name.
fn strip_abi_type_modifiers(mut ty: &str) -> &str {
    ty = ty.trim();
    loop {
        if let Some(inner) = ty
            .strip_suffix('$')
            .or_else(|| ty.strip_suffix('?'))
            .or_else(|| ty.strip_suffix("[]"))
        {
            ty = inner.trim();
            continue;
        }
        if let Some(bracket) = ty.rfind('[')
            && ty.ends_with(']')
            && bracket + 1 < ty.len() - 1
            && ty[bracket + 1..ty.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            ty = ty[..bracket].trim();
            continue;
        }
        return ty;
    }
}

/// Lightweight ABI type schema cached alongside [`AbiHandle`] to normalize `rs_abieos` JSON
/// output to Spring 1.2.2 parity (lowercase hex for `bytes`/`checksum*`/`float128`,
/// `stringify_large_ints_and_doubles` for `int64`/`uint64`/`float32`/`float64`, and
/// `uint8_t` `0`/`1` integers for `bool`).
#[derive(Debug, Default)]
pub(crate) struct AbiSchema {
    typedefs: HashMap<String, String>,
    structs: HashMap<String, AbiStructSchema>,
    variants: HashMap<String, Vec<String>>,
    /// `true` if any typedef, struct field, or variant alternative references ABI `"bool"`.
    has_bool: bool,
}

#[derive(Debug)]
struct AbiStructSchema {
    base: String,
    fields: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct RawAbiSchemaJson {
    #[serde(default)]
    types: Vec<RawAbiTypedef>,
    #[serde(default)]
    structs: Vec<RawAbiStruct>,
    #[serde(default)]
    variants: Vec<RawAbiVariant>,
}

#[derive(Deserialize)]
struct RawAbiTypedef {
    new_type_name: String,
    #[serde(rename = "type")]
    target_type: String,
}

#[derive(Deserialize)]
struct RawAbiStruct {
    name: String,
    #[serde(default)]
    base: String,
    #[serde(default)]
    fields: Vec<RawAbiField>,
}

#[derive(Deserialize)]
struct RawAbiField {
    name: String,
    #[serde(rename = "type")]
    field_type: String,
}

#[derive(Deserialize)]
struct RawAbiVariant {
    name: String,
    #[serde(default)]
    types: Vec<String>,
}

#[derive(Clone, Copy)]
enum JsonTarget<'a> {
    Spring,
    Encoder(&'a AtomicBool),
}

// Only rewrite typed ABI fields. Memo text, map keys and variant tags can
// legitimately contain exactly the same strings as public keys.
fn prepare_key(ty: &str, value: &mut Value) -> Result<(), AbiCodecError> {
    let Value::String(s) = value else {
        return Ok(());
    };
    let invalid = |e: antelope_crypto::CryptoError| AbiCodecError::Other(e.to_string());
    if ty == "public_key"
        && let Some((prefix, body)) = split_hex_k1_wallet_key(s)
    {
        let digits = body
            .strip_prefix("0x")
            .or_else(|| body.strip_prefix("0X"))
            .unwrap_or(body);
        // Already compressed keys (including stored opaque bytes) are native
        // rs_abieos input. Validate and compress only Spring's longer forms.
        if matches!(digits.len(), 128 | 130) {
            let key = alcor_strings::parse_em_public_key_body(digits).map_err(invalid)?;
            *s = format!("{prefix}0x{}", hex::encode(key));
        }
    } else if ty == "public_key"
        && let Some(body) = s.strip_prefix("PUB_ED_")
    {
        alcor_strings::check_ed_body_len::<32>(body, "ED public key").map_err(invalid)?;
    } else if ty == "signature"
        && let Some(body) = s.strip_prefix("SIG_ED_")
    {
        alcor_strings::check_ed_body_len::<96>(body, "ED signature").map_err(invalid)?;
    } else if ty == "private_key"
        && let Some(body) = s.strip_prefix("PVT_ED_")
    {
        alcor_strings::check_ed_body_len::<64>(body, "ED private key").map_err(invalid)?;
    }
    Ok(())
}

impl AbiSchema {
    /// Parses the lightweight schema from raw binary ABI bytes.
    #[must_use]
    pub(crate) fn from_abi_bin(bytes: &[u8]) -> Self {
        let Ok(json_str) = Abieos::new().abi_bin_to_json(bytes) else {
            return Self::default();
        };
        let Ok(raw) = serde_json::from_str::<RawAbiSchemaJson>(&json_str) else {
            return Self::default();
        };
        let mut has_bool = false;
        let mut typedefs = HashMap::with_capacity(raw.types.len());
        for td in raw.types {
            if strip_abi_type_modifiers(&td.target_type) == "bool" {
                has_bool = true;
            }
            typedefs.insert(td.new_type_name, td.target_type);
        }
        let mut structs = HashMap::with_capacity(raw.structs.len());
        for st in raw.structs {
            let fields = st
                .fields
                .into_iter()
                .map(|f| {
                    if strip_abi_type_modifiers(&f.field_type) == "bool" {
                        has_bool = true;
                    }
                    (f.name, f.field_type)
                })
                .collect();
            structs.insert(
                st.name,
                AbiStructSchema {
                    base: st.base,
                    fields,
                },
            );
        }
        let mut variants = HashMap::with_capacity(raw.variants.len());
        for var in raw.variants {
            if var
                .types
                .iter()
                .any(|t| strip_abi_type_modifiers(t) == "bool")
            {
                has_bool = true;
            }
            variants.insert(var.name, var.types);
        }
        Self {
            typedefs,
            structs,
            variants,
            has_bool,
        }
    }

    /// Resolves typedef aliases to their underlying type name (with cycle protection).
    fn resolve_typedef<'a>(&'a self, mut ty: &'a str) -> &'a str {
        for _ in 0..32 {
            let Some(next) = self.typedefs.get(ty) else {
                break;
            };
            ty = next.as_str();
        }
        ty
    }

    /// Normalizes a decoded `rs_abieos` JSON value in-place to match Spring 1.2.2's
    /// `fc::json` (`stringify_large_ints_and_doubles` + lowercase hex).
    ///
    /// Fails where Spring's `abi_serializer` refuses to unpack: a struct with no fields
    /// (`abi_serializer.cpp`, "Unable to unpack '…' from stream"), so callers fall back to hex
    /// like Spring does.
    pub(crate) fn normalize_spring_json(
        &self,
        type_name: &str,
        value: &mut Value,
    ) -> Result<(), AbiCodecError> {
        self.normalize_inner(type_name, value, 0, JsonTarget::Spring)
    }

    fn normalize_inner(
        &self,
        raw_type: &str,
        value: &mut Value,
        depth: usize,
        target: JsonTarget<'_>,
    ) -> Result<(), AbiCodecError> {
        if let JsonTarget::Encoder(cancel) = target {
            ensure_not_cancelled(cancel)?;
        }
        if depth >= MAX_NORMALIZE_DEPTH {
            return Ok(());
        }
        // Strip binary extension suffix (`T$`) and resolve typedefs.
        let ty = self.resolve_typedef(raw_type.trim());
        if let Some(inner) = ty.strip_suffix('$') {
            return self.normalize_inner(inner, value, depth + 1, target);
        }
        if let Some(inner) = ty.strip_suffix('?') {
            if !value.is_null() {
                self.normalize_inner(inner, value, depth + 1, target)?;
            }
            return Ok(());
        }
        if let Some(inner) = ty.strip_suffix("[]") {
            if let Some(arr) = value.as_array_mut() {
                for item in arr {
                    self.normalize_inner(inner, item, depth + 1, target)?;
                }
            }
            return Ok(());
        }
        // Fixed-size arrays `T[N]`.
        if let Some(bracket) = ty.rfind('[')
            && ty.ends_with(']')
            && bracket + 1 < ty.len() - 1
            && ty[bracket + 1..ty.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            let inner = &ty[..bracket];
            if let Some(arr) = value.as_array_mut() {
                for item in arr {
                    self.normalize_inner(inner, item, depth + 1, target)?;
                }
            }
            return Ok(());
        }

        match ty {
            "public_key" | "signature" | "private_key"
                if matches!(target, JsonTarget::Encoder(_)) =>
            {
                return prepare_key(ty, value);
            }
            // Spring `abi_serializer.cpp` registers `"bool"` via `pack_unpack<uint8_t>()`, so
            // clients may pass integer `0`/`1` (e.g. round-tripping decoded ABI JSON) as well as
            // JSON `false`/`true`. `rs_abieos` only accepts JSON booleans when encoding `"bool"`,
            // so convert `0`/`1` -> `false`/`true` on the encoder path.
            "bool" if matches!(target, JsonTarget::Encoder(_)) => {
                if let Value::Number(n) = value {
                    match n.as_u64() {
                        Some(0) => *value = Value::Bool(false),
                        Some(1) => *value = Value::Bool(true),
                        _ => {}
                    }
                }
                return Ok(());
            }
            _ if matches!(target, JsonTarget::Encoder(_)) => {}
            // Spring `abi_serializer.cpp` registers `"bool"` via `pack_unpack<uint8_t>()`,
            // emitting JSON integer `0` or `1` instead of JSON `false` or `true`.
            "bool" => {
                if let Value::Bool(b) = value {
                    *value = Value::Number(Number::from(u8::from(*b)));
                }
                return Ok(());
            }
            // Spring `fc::to_hex` always emits lowercase hex; `rs_abieos` emits uppercase.
            "bytes" | "checksum160" | "checksum256" | "checksum512" | "float128" => {
                if let Value::String(s) = value {
                    s.make_ascii_lowercase();
                }
                return Ok(());
            }
            // Spring `fc::json` `stringify_large_ints_and_doubles`: `|v| <= 0xffffffff` is a
            // JSON number; larger magnitudes stay quoted decimal strings.
            "int64" => {
                let parsed = match value {
                    Value::String(s) => s.parse::<i64>().ok(),
                    Value::Number(n) => n.as_i64(),
                    _ => None,
                };
                if let Some(v) = parsed {
                    *value = spring_i64_json(v);
                }
                return Ok(());
            }
            "uint64" => {
                let parsed = match value {
                    Value::String(s) => s.parse::<u64>().ok(),
                    Value::Number(n) => n.as_u64(),
                    _ => None,
                };
                if let Some(v) = parsed {
                    *value = spring_u64_json(v);
                }
                return Ok(());
            }
            // Spring `fc::json` `stringify_large_ints_and_doubles` always emits `double_type`
            // (`float32`/`float64`) as a quoted fixed-17 string via `s_fc_to_string(double)`.
            "float" | "float32" | "double" | "float64" => {
                if let Value::Number(n) = value
                    && let Some(d) = n.as_f64()
                {
                    *value = spring_f64_json(d);
                }
                return Ok(());
            }
            // `rs_abieos` prints `time_point_sec` with `.000`; Spring prints whole seconds.
            "time_point_sec" => {
                if let Value::String(t) = value
                    && let Some(whole) = t.strip_suffix(".000")
                {
                    *t = whole.to_owned();
                }
                return Ok(());
            }
            // `rs_abieos` prints `EM` and `TR` keys as `PUB_EM_0x` / `PUB_TR_0x` + the compressed
            // point; the Spring string form is the uncompressed point without `0x`.
            "public_key" => {
                if let Value::String(key) = value
                    && let Some((prefix, body)) = split_hex_k1_wallet_key(key)
                    && let Ok(compressed) = alcor_strings::parse_em_public_key_body(body)
                {
                    *key = format!("{prefix}{}", alcor_strings::em_public_key_body(&compressed));
                }
                return Ok(());
            }
            // Built-ins that need no post-normalization (`string`, `name`, `asset`,
            // `signature`, `block_timestamp_type`, small ints, etc.).
            "int8"
            | "uint8"
            | "int16"
            | "uint16"
            | "int32"
            | "uint32"
            | "int128"
            | "uint128"
            | "varuint32"
            | "varint32"
            | "time_point"
            | "block_timestamp"
            | "block_timestamp_type"
            | "name"
            | "string"
            | "private_key"
            | "signature"
            | "symbol"
            | "symbol_code"
            | "asset"
            | "bitset" => {
                return Ok(());
            }
            _ => {}
        }

        // Variants: `["alt_type_name", inner_value]`.
        if self.variants.contains_key(ty) {
            if let Some([Value::String(alt_ty), inner]) =
                value.as_array_mut().map(Vec::as_mut_slice)
            {
                self.normalize_inner(alt_ty, inner, depth + 1, target)?;
            }
            return Ok(());
        }

        // Structs (including base struct inheritance chain).
        if let Some(obj) = value.as_object_mut() {
            if matches!(target, JsonTarget::Spring)
                && obj.is_empty()
                && self.structs.contains_key(ty)
            {
                return Err(AbiCodecError::Other(format!(
                    "Unable to unpack '{ty}' from stream"
                )));
            }
            let mut visited = HashSet::new();
            let mut cur_name = ty;
            while visited.insert(cur_name) {
                let Some(st) = self.structs.get(cur_name) else {
                    break;
                };
                for (field_name, field_type) in &st.fields {
                    if let Some(field_val) = obj.get_mut(field_name) {
                        self.normalize_inner(field_type, field_val, depth + 1, target)?;
                    }
                }
                if st.base.is_empty() {
                    break;
                }
                cur_name = self.resolve_typedef(&st.base);
            }
        }
        Ok(())
    }
}

/// Why an ABI (de)serialization stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AbiCodecError {
    /// The request was cancelled (it already timed out).
    Cancelled,
    /// The per-call `abi-serializer-max-time-ms` deadline expired.
    Deadline(String),
    /// The value nests deeper than the recursion limit.
    RecursionDepth(String),
    /// Any other ABI, unpack or pack failure, including the `rs_abieos` work budgets.
    Other(String),
}

impl AbiCodecError {
    pub(crate) fn classify(msg: String) -> Self {
        let lower = msg.to_ascii_lowercase();
        if lower.contains("serialization cancelled") {
            Self::Cancelled
        } else if lower.contains("deadline exceeded") {
            Self::Deadline(msg)
        } else if lower.contains("recursion limit") {
            Self::RecursionDepth(msg)
        } else {
            Self::Other(msg)
        }
    }

    /// Maps the failure onto Spring's error codes: `abi_serialization_deadline_exception`
    /// (`3015010`), `abi_recursion_depth_exception` (`3015011`) or `abi_exception`
    /// (`3015000`), all HTTP `500`. A cancelled request maps to `deadline_exception` (`408`),
    /// which is what the client already received.
    #[must_use]
    pub(crate) fn into_api_error(self, context: &str) -> ApiError {
        match self {
            Self::Cancelled => ApiError::Timeout(format!(
                "{context}: ABI serialization cancelled: the request exceeded its deadline"
            )),
            Self::Deadline(msg) => ApiError::Spring(SpringRpcError::AbiSerializationDeadline(
                format!("{context}: {msg}"),
            )),
            Self::RecursionDepth(msg) => ApiError::Spring(SpringRpcError::AbiRecursionDepth(
                format!("{context}: {msg}"),
            )),
            Self::Other(msg) => ApiError::AbiError(format!("{context}: {msg}")),
        }
    }
}

/// Fails with [`AbiCodecError::Cancelled`] once `cancel` is set. `rs_abieos` polls the flag
/// only every so many operations, so callers check it before each value as well.
pub(crate) fn ensure_not_cancelled(cancel: &AtomicBool) -> Result<(), AbiCodecError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(AbiCodecError::Cancelled);
    }
    Ok(())
}

/// Pre-parsed ABI handle paired with its cached [`AbiSchema`] for Spring 1.2.2 JSON parity.
pub(crate) struct AbiEntry {
    handle: AbiHandle,
    schema: Arc<AbiSchema>,
}

impl AbiEntry {
    #[must_use]
    pub(crate) fn type_for_table(&self, table: u64) -> Option<&str> {
        self.handle.type_for_table(table)
    }

    #[must_use]
    pub(crate) fn type_for_action(&self, action: u64) -> Option<&str> {
        self.handle.type_for_action(action)
    }
}

/// Decodes `bin` as `type_name` into Spring-normalized JSON, honoring the handle's limits,
/// chain timing (`block_timestamp_type`), key format, and `cancel`.
pub(crate) fn bin_to_json_value(
    entry: &mut AbiEntry,
    type_name: &str,
    bin: &[u8],
    cancel: &AtomicBool,
) -> Result<Value, AbiCodecError> {
    ensure_not_cancelled(cancel)?;
    let mut out = String::new();
    entry
        .handle
        .bin_to_json_into_with_cancel(type_name, bin, &mut out, cancel)
        .map_err(|e| AbiCodecError::classify(e.to_string()))?;
    let mut val: Value = serde_json::from_str(&out)
        .map_err(|e| AbiCodecError::Other(format!("decoded '{type_name}' is not JSON: {e}")))?;
    entry.schema.normalize_spring_json(type_name, &mut val)?;
    Ok(val)
}

/// Encodes `json` as `type_name`, honoring the handle's limits, chain timing, and `cancel`.
pub(crate) fn json_to_bin(
    entry: &mut AbiEntry,
    type_name: &str,
    json: &str,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, AbiCodecError> {
    ensure_not_cancelled(cancel)?;
    // Avoid parsing ordinary requests twice. Escaped JSON can spell a key
    // prefix using Unicode escapes even when its literal bytes aren't present,
    // and ABIs containing `"bool"` may pass `0`/`1` integers matching Spring.
    let normalized;
    let json = if entry.schema.has_bool
        || strip_abi_type_modifiers(type_name) == "bool"
        || json.contains("PUB_EM_")
        || json.contains("PUB_TR_")
        || json.contains("_ED_")
        || json.contains("\\u")
    {
        let mut value =
            serde_json::from_str(json).map_err(|e| AbiCodecError::Other(e.to_string()))?;
        entry
            .schema
            .normalize_inner(type_name, &mut value, 0, JsonTarget::Encoder(cancel))?;
        normalized = value.to_string();
        normalized.as_str()
    } else {
        json
    };
    let mut out = Vec::new();
    entry
        .handle
        .json_to_bin_into_with_cancel(type_name, json, &mut out, cancel)
        .map_err(|e| AbiCodecError::classify(e.to_string()))?;
    Ok(out)
}

struct PooledAbi {
    account: Name,
    digest: Checksum256,
    entry: AbiEntry,
}

thread_local! {
    /// Per worker thread, least recently used first.
    static ABI_POOL: RefCell<Vec<PooledAbi>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
thread_local! {
    /// Test probe: ABIs parsed on this thread.
    static ABI_PARSES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Test probe: the number of ABIs parsed on the current thread.
#[cfg(test)]
pub(crate) fn abi_parses_on_this_thread() -> u64 {
    ABI_PARSES.with(std::cell::Cell::get)
}

/// Test probe: the number of handles pooled on the current thread.
#[cfg(test)]
pub(crate) fn pooled_abis_on_this_thread() -> usize {
    ABI_POOL.with(|pool| pool.borrow().len())
}

fn checkout(
    account: Name,
    bytes: &[u8],
    options: &CodecOptions,
) -> Result<(Checksum256, AbiEntry), String> {
    let digest = sha256(bytes);
    let pooled = ABI_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        pool.iter()
            .position(|p| p.account == account && p.digest == digest)
            .map(|pos| pool.remove(pos).entry)
    });
    if let Some(mut entry) = pooled {
        if entry.handle.options() == options {
            return Ok((digest, entry));
        }
        if entry.handle.set_options(options.clone()).is_ok() {
            return Ok((digest, entry));
        }
    }
    #[cfg(test)]
    ABI_PARSES.with(|n| n.set(n.get() + 1));
    let handle =
        AbiHandle::from_bin_with_options(bytes, options.clone()).map_err(|e| e.to_string())?;
    let schema = Arc::new(AbiSchema::from_abi_bin(bytes));
    Ok((digest, AbiEntry { handle, schema }))
}

fn checkin(account: Name, digest: Checksum256, entry: AbiEntry) {
    ABI_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        pool.retain(|p| !(p.account == account && p.digest == digest));
        pool.push(PooledAbi {
            account,
            digest,
            entry,
        });
        if pool.len() > THREAD_ABI_POOL_ENTRIES {
            let excess = pool.len() - THREAD_ABI_POOL_ENTRIES;
            pool.drain(..excess);
        }
    });
}

enum Slot {
    /// The account has no ABI (or it could not be read).
    Missing,
    /// The ABI does not parse.
    Invalid(String),
    Ready {
        digest: Checksum256,
        entry: Box<AbiEntry>,
    },
}

/// The ABIs used by one request, checked out of the worker's pool and returned on drop.
pub(crate) struct RequestAbis<'c> {
    options: CodecOptions,
    cancel: &'c AtomicBool,
    slots: HashMap<Name, Slot>,
}

impl<'c> RequestAbis<'c> {
    /// Starts a request with Spring's per-call deadline `max_time_ms`, active chain `timing`,
    /// and its cancel flag.
    #[must_use]
    pub(crate) fn new(
        max_time_ms: Option<u64>,
        timing: TimingSpec,
        cancel: &'c AtomicBool,
    ) -> Self {
        Self {
            options: codec_options_with_timing(max_time_ms, timing),
            cancel,
            slots: HashMap::new(),
        }
    }

    /// The request's cancel flag.
    #[must_use]
    pub(crate) const fn cancel(&self) -> &'c AtomicBool {
        self.cancel
    }

    /// `true` once the request was cancelled.
    #[must_use]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// The [`AbiEntry`] for `account`, reading its ABI bytes with `load` on first use in this
    /// request (`None` or empty bytes = no ABI). `Ok(None)` when the account has no ABI,
    /// `Err` when its ABI does not parse.
    pub(crate) fn handle(
        &mut self,
        account: Name,
        load: impl FnOnce() -> Option<Vec<u8>>,
    ) -> Result<Option<&mut AbiEntry>, String> {
        let options = &self.options;
        let slot = self.slots.entry(account).or_insert_with(|| {
            match load().filter(|bytes| !bytes.is_empty()) {
                None => Slot::Missing,
                Some(bytes) => match checkout(account, &bytes, options) {
                    Ok((digest, entry)) => Slot::Ready {
                        digest,
                        entry: Box::new(entry),
                    },
                    Err(e) => Slot::Invalid(e),
                },
            }
        });
        match slot {
            Slot::Missing => Ok(None),
            Slot::Invalid(e) => Err(e.clone()),
            Slot::Ready { entry, .. } => Ok(Some(entry)),
        }
    }
}

impl Drop for RequestAbis<'_> {
    fn drop(&mut self) {
        for (account, slot) in self.slots.drain() {
            if let Slot::Ready { digest, entry } = slot {
                checkin(account, digest, *entry);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rs_abieos::Abieos;
    use std::str::FromStr;

    fn abi_bin(json: &str) -> Vec<u8> {
        Abieos::new().abi_json_to_bin(json).expect("compile ABI")
    }

    fn abi_json(structs: &str, actions: &str) -> String {
        format!(
            r#"{{"version":"eosio::abi/1.1","types":[],"structs":[{structs}],"actions":[{actions}],
            "tables":[],"ricardian_clauses":[],"error_messages":[],"abi_extensions":[],"variants":[]}}"#
        )
    }

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    #[test]
    fn prr045_errors_map_to_spring_abi_codes() {
        let code = |e: AbiCodecError| e.into_api_error("ctx").to_spring_rpc_error().fc_code();
        assert_eq!(
            code(AbiCodecError::classify(
                "ABI serialization deadline exceeded".into()
            )),
            3_015_010
        );
        assert_eq!(
            code(AbiCodecError::classify(
                "ABI recursion limit reached (depth 64 >= 64)".into()
            )),
            3_015_011
        );
        assert_eq!(
            code(AbiCodecError::classify(
                "ABI operation budget exceeded".into()
            )),
            3_015_000
        );
        let cancelled = AbiCodecError::classify("ABI serialization cancelled".into());
        assert_eq!(cancelled, AbiCodecError::Cancelled);
        assert_eq!(
            cancelled
                .into_api_error("ctx")
                .to_spring_rpc_error()
                .http_status(),
            408
        );
    }

    /// A self-recursive optional type and a huge count of empty structs are refused by the
    /// codec limits instead of overflowing the stack or spinning (PRR-014/015 regressions).
    #[test]
    fn prr045_hostile_payloads_hit_codec_limits() {
        let abi = abi_bin(&abi_json(
            r#"{"name":"node","base":"","fields":[{"name":"next","type":"node?"}]},
               {"name":"empty","base":"","fields":[]},
               {"name":"holder","base":"","fields":[{"name":"items","type":"empty[]"}]}"#,
            r#"{"name":"node","type":"node","ricardian_contract":""},
               {"name":"holder","type":"holder","ricardian_contract":""}"#,
        ));
        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let handle = abis
            .handle(name("hostile"), || Some(abi.clone()))
            .unwrap()
            .unwrap();

        let mut deep = vec![1u8; 100_000];
        deep.push(0);
        let err = bin_to_json_value(handle, "node", &deep, &cancel).unwrap_err();
        assert!(matches!(err, AbiCodecError::RecursionDepth(_)), "{err:?}");

        // varuint32 count 2^32 - 1 of a zero-width struct.
        let huge = [0xff, 0xff, 0xff, 0xff, 0x0f];
        let err = bin_to_json_value(handle, "holder", &huge, &cancel).unwrap_err();
        assert!(matches!(err, AbiCodecError::Other(_)), "{err:?}");
    }

    #[test]
    fn prr045_deadline_and_cancel_stop_a_decode() {
        let abi = abi_bin(&abi_json(
            r#"{"name":"blob","base":"","fields":[{"name":"items","type":"uint8[]"}]}"#,
            r#"{"name":"blob","type":"blob","ricardian_contract":""}"#,
        ));
        let bin = [3u8, 1, 2, 3];
        let not_cancelled = AtomicBool::new(false);

        // A zero deadline (Spring `abi-serializer-max-time-ms`) expires at the first poll.
        let mut abis = RequestAbis::new(Some(0), DEFAULT_CHAIN_TIMING, &not_cancelled);
        let handle = abis
            .handle(name("blob"), || Some(abi.clone()))
            .unwrap()
            .unwrap();
        let err = bin_to_json_value(handle, "blob", &bin, &not_cancelled).unwrap_err();
        assert!(matches!(err, AbiCodecError::Deadline(_)), "{err:?}");
        let err = json_to_bin(handle, "blob", r#"{"items":[1,2,3]}"#, &not_cancelled).unwrap_err();
        assert!(matches!(err, AbiCodecError::Deadline(_)), "{err:?}");
        drop(abis);

        // The pooled handle picks up the request's limits: the default decodes again.
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &not_cancelled);
        let handle = abis
            .handle(name("blob"), || Some(abi.clone()))
            .unwrap()
            .unwrap();
        let val = bin_to_json_value(handle, "blob", &bin, &not_cancelled).unwrap();
        assert_eq!(val, serde_json::json!({"items": [1, 2, 3]}));

        let cancelled = AtomicBool::new(true);
        let err = bin_to_json_value(handle, "blob", &bin, &cancelled).unwrap_err();
        assert_eq!(err, AbiCodecError::Cancelled);
        let err = json_to_bin(handle, "blob", r#"{"items":[]}"#, &cancelled).unwrap_err();
        assert_eq!(err, AbiCodecError::Cancelled);
    }

    #[test]
    fn prr045_thread_pool_reuses_handles_and_is_bounded() {
        let abi_a = abi_bin(&abi_json(
            r#"{"name":"a","base":"","fields":[{"name":"x","type":"uint8"}]}"#,
            r#"{"name":"a","type":"a","ricardian_contract":""}"#,
        ));
        let abi_b = abi_bin(&abi_json(
            r#"{"name":"b","base":"","fields":[{"name":"y","type":"uint16"}]}"#,
            r#"{"name":"a","type":"b","ricardian_contract":""}"#,
        ));
        let cancel = AtomicBool::new(false);
        let parses = abi_parses_on_this_thread();
        for _ in 0..3 {
            let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
            assert!(
                abis.handle(name("acct"), || Some(abi_a.clone()))
                    .unwrap()
                    .is_some()
            );
            // A second lookup in the same request does not read the ABI again.
            assert!(
                abis.handle(name("acct"), || unreachable!())
                    .unwrap()
                    .is_some()
            );
        }
        assert_eq!(abi_parses_on_this_thread(), parses + 1);

        // `setabi`: new bytes, new digest, new parse, and the new types are used.
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let handle = abis
            .handle(name("acct"), || Some(abi_b.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(handle.type_for_action(name("a").as_u64()), Some("b"));
        drop(abis);
        assert_eq!(abi_parses_on_this_thread(), parses + 2);

        // Missing and invalid ABIs are reported, not pooled.
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        assert!(abis.handle(name("none"), || None).unwrap().is_none());
        assert!(
            abis.handle(name("empty"), || Some(Vec::new()))
                .unwrap()
                .is_none()
        );
        assert!(abis.handle(name("junk"), || Some(vec![0xff; 3])).is_err());
        drop(abis);

        for i in 0..(THREAD_ABI_POOL_ENTRIES as u64 + 8) {
            let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
            abis.handle(Name(i + 1), || Some(abi_a.clone()))
                .unwrap()
                .unwrap();
        }
        assert_eq!(pooled_abis_on_this_thread(), THREAD_ABI_POOL_ENTRIES);
    }

    /// Issue #6: `block_timestamp_type` must decode and encode using the active chain's
    /// `TimingSpec` across top-level fields, base structs, nested structs, typedefs, arrays,
    /// optionals, and variants.
    #[test]
    fn issue6_block_timestamp_uses_active_chain_timing_alcor_and_vaulta() {
        const ALCOR_TIMING: TimingSpec = TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 1_735_689_600_000, // 2025-01-01T00:00:00.000Z
            blocks_per_round: 30,
        };
        let abi = abi_bin(
            r#"{
                "version": "eosio::abi/1.1",
                "types": [
                    { "new_type_name": "slot_alias", "type": "block_timestamp_type" }
                ],
                "structs": [
                    { "name": "base_ts", "base": "", "fields": [
                        { "name": "last_name_close", "type": "block_timestamp_type" }
                    ]},
                    { "name": "inner_ts", "base": "", "fields": [
                        { "name": "aliased", "type": "slot_alias" }
                    ]},
                    { "name": "global_like", "base": "base_ts", "fields": [
                        { "name": "last_producer_schedule_update", "type": "block_timestamp_type" },
                        { "name": "nested", "type": "inner_ts" },
                        { "name": "slots", "type": "slot_alias[]" },
                        { "name": "maybe_slot", "type": "block_timestamp_type?" },
                        { "name": "choice", "type": "ts_variant" }
                    ]}
                ],
                "actions": [],
                "tables": [
                    { "name": "global", "index_type": "i64", "key_names": [], "key_types": [], "type": "global_like" }
                ],
                "ricardian_clauses": [],
                "error_messages": [],
                "abi_extensions": [],
                "variants": [
                    { "name": "ts_variant", "types": ["uint32", "block_timestamp_type"] }
                ]
            }"#,
        );

        let slot_alcor: u32 = 306_065_671;
        let slot_zero: u32 = 0;
        let mut bin = Vec::new();
        bin.extend_from_slice(&slot_zero.to_le_bytes()); // base_ts.last_name_close = 0
        bin.extend_from_slice(&slot_alcor.to_le_bytes()); // last_producer_schedule_update
        bin.extend_from_slice(&slot_alcor.to_le_bytes()); // nested.aliased
        bin.push(2); // slots.len() = 2
        bin.extend_from_slice(&slot_zero.to_le_bytes());
        bin.extend_from_slice(&slot_alcor.to_le_bytes());
        bin.push(1); // maybe_slot = Some(...)
        bin.extend_from_slice(&slot_alcor.to_le_bytes());
        bin.push(1); // ts_variant tag 1 = block_timestamp_type
        bin.extend_from_slice(&slot_alcor.to_le_bytes());

        let cancel = AtomicBool::new(false);

        // 1. Alcor Testnet (2025-01-01, 200ms): exact Boni repro values.
        let mut alcor_abis = RequestAbis::new(Some(15), ALCOR_TIMING, &cancel);
        let entry = alcor_abis
            .handle(name("eosio"), || Some(abi.clone()))
            .unwrap()
            .unwrap();
        let alcor_val = bin_to_json_value(entry, "global_like", &bin, &cancel).unwrap();
        assert_eq!(alcor_val["last_name_close"], "2025-01-01T00:00:00.000");
        assert_eq!(
            alcor_val["last_producer_schedule_update"],
            "2026-12-10T11:38:54.200"
        );
        assert_eq!(alcor_val["nested"]["aliased"], "2026-12-10T11:38:54.200");
        assert_eq!(
            alcor_val["slots"],
            serde_json::json!(["2025-01-01T00:00:00.000", "2026-12-10T11:38:54.200"])
        );
        assert_eq!(alcor_val["maybe_slot"], "2026-12-10T11:38:54.200");
        assert_eq!(
            alcor_val["choice"],
            serde_json::json!(["block_timestamp_type", "2026-12-10T11:38:54.200"])
        );
        // Round-trip json_to_bin preserves the exact slot bytes under Alcor timing.
        let alcor_reencoded = json_to_bin(
            entry,
            "global_like",
            &serde_json::to_string(&alcor_val).unwrap(),
            &cancel,
        )
        .unwrap();
        assert_eq!(alcor_reencoded, bin);
        drop(alcor_abis);

        // 2. Vaulta / EOS default (2000-01-01, 500ms) on the SAME pooled thread stays bit-identical.
        let mut eos_abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let entry = eos_abis
            .handle(name("eosio"), || Some(abi.clone()))
            .unwrap()
            .unwrap();
        let eos_val = bin_to_json_value(entry, "global_like", &bin, &cancel).unwrap();
        assert_eq!(eos_val["last_name_close"], "2000-01-01T00:00:00.000");
        assert_eq!(
            eos_val["last_producer_schedule_update"],
            "2004-11-06T05:07:15.500"
        );
        assert_eq!(eos_val["nested"]["aliased"], "2004-11-06T05:07:15.500");
        assert_eq!(
            eos_val["slots"],
            serde_json::json!(["2000-01-01T00:00:00.000", "2004-11-06T05:07:15.500"])
        );
        assert_eq!(eos_val["maybe_slot"], "2004-11-06T05:07:15.500");
        assert_eq!(
            eos_val["choice"],
            serde_json::json!(["block_timestamp_type", "2004-11-06T05:07:15.500"])
        );
    }

    /// `time_point_sec` and Alcor `EM` / `ED` keys print the way alcor-chain's Spring prints
    /// them (values from Alcor Testnet: `tvpqauth1111::exec`, accounts `loademaaaaag` /
    /// `loadedaaaaad`).
    #[test]
    fn time_point_sec_and_alcor_keys_match_spring() {
        let abi = abi_bin(
            r#"{
                "version": "eosio::abi/1.1",
                "types": [],
                "structs": [
                    { "name": "row", "base": "", "fields": [
                        { "name": "expiration", "type": "time_point_sec" },
                        { "name": "em", "type": "public_key" },
                        { "name": "ed", "type": "public_key" }
                    ]}
                ],
                "actions": [],
                "tables": [],
                "ricardian_clauses": [],
                "error_messages": [],
                "abi_extensions": [],
                "variants": []
            }"#,
        );
        let mut bin = Vec::new();
        bin.extend_from_slice(&1_796_833_969_u32.to_le_bytes()); // 2026-12-09T16:32:49
        bin.push(3); // EM
        bin.extend_from_slice(
            &hex::decode("02fc1c4b9cb3cb694770ab124ad378d61ece3c56d0e1945fb4d226950bedbc3d57")
                .unwrap(),
        );
        bin.push(4); // ED
        bin.extend_from_slice(
            &hex::decode("093b617623949355f5399796e308add75c032c71fb448560d140801c471fbec3")
                .unwrap(),
        );

        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let entry = abis.handle(name("keys"), || Some(abi)).unwrap().unwrap();
        let val = bin_to_json_value(entry, "row", &bin, &cancel).unwrap();

        assert_eq!(val["expiration"], "2026-12-09T16:32:49");
        assert_eq!(
            val["em"],
            "PUB_EM_04fc1c4b9cb3cb694770ab124ad378d61ece3c56d0e1945fb4d226950bedbc3d57c2aa5c3f14a6a2b8d1b8d9ab80b3fc6f11f65785281d3a3868568c2c5105f084"
        );
        assert_eq!(
            val["ed"],
            "PUB_ED_d3BnJPPEyCfyBakQ2tUYbZuxEAaut2mt2VBD3AHCtMx"
        );
        assert_eq!(
            json_to_bin(entry, "row", &val.to_string(), &cancel).unwrap(),
            bin
        );
    }

    #[test]
    fn alcor_typed_keys_round_trip_without_rewriting_memo_text() {
        let abi = abi_bin(
            r#"{
            "version":"eosio::abi/1.1",
            "types":[{"new_type_name":"key_alias","type":"public_key"}],
            "structs":[
                {"name":"base","base":"","fields":[{"name":"memo","type":"string"}]},
                {"name":"row","base":"base","fields":[{"name":"keys","type":"key_alias[]"},{"name":"choice","type":"choice"}]}
            ],
            "variants":[{"name":"choice","types":["public_key","string"]}]
        }"#,
        );
        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let entry = abis.handle(name("keys"), || Some(abi)).unwrap().unwrap();
        let compressed = "02fc1c4b9cb3cb694770ab124ad378d61ece3c56d0e1945fb4d226950bedbc3d57";
        let key = format!(
            "PUB_EM_{}",
            alcor_strings::em_public_key_body(
                &hex::decode(compressed).unwrap().try_into().unwrap()
            )
        );
        let input = serde_json::json!({"memo":key, "keys":[key], "choice":["public_key",key]});
        let bin = json_to_bin(entry, "row", &input.to_string(), &cancel).unwrap();
        assert_eq!(
            bin_to_json_value(entry, "row", &bin, &cancel).unwrap(),
            input
        );
        let invalid = format!("\"PUB_EM_04{}\"", "ff".repeat(64));
        assert!(json_to_bin(entry, "public_key", &invalid, &cancel).is_err());
        let oversized = format!("\"PUB_ED_{}\"", "1".repeat(45));
        assert!(json_to_bin(entry, "public_key", &oversized, &cancel).is_err());
    }

    /// `TR` keys and signatures print like `EM` ones under their own prefix, both ways.
    #[test]
    fn tron_keys_and_signatures_round_trip() {
        let abi = abi_bin(
            r#"{
                "version": "eosio::abi/1.1",
                "structs": [
                    { "name": "row", "base": "", "fields": [
                        { "name": "key", "type": "public_key" },
                        { "name": "sig", "type": "signature" }
                    ]}
                ]
            }"#,
        );
        let compressed = "038318535b54105d4a7aae60c08fc45f9687181b4fdfc625bd1a753fa7397fed75";
        let sig = concat!(
            "07ecaaa816701bc0954ac62182e0455d0a7a229c6b4b5077526feb1372e7bdb2",
            "665696034727880ab806b0c33f0b7552ed0a17b0b8923bb03729857e8159b0f01c",
        );
        let mut bin = vec![10];
        bin.extend_from_slice(&hex::decode(compressed).unwrap());
        bin.push(10);
        bin.extend_from_slice(&hex::decode(sig).unwrap());

        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let entry = abis.handle(name("keys"), || Some(abi)).unwrap().unwrap();
        let val = bin_to_json_value(entry, "row", &bin, &cancel).unwrap();

        let key = format!(
            "PUB_TR_{}",
            alcor_strings::em_public_key_body(
                &hex::decode(compressed).unwrap().try_into().unwrap()
            )
        );
        assert_eq!(val["key"], key.as_str());
        assert_eq!(val["sig"], format!("SIG_TR_0x{sig}"));
        assert_eq!(
            json_to_bin(entry, "row", &val.to_string(), &cancel).unwrap(),
            bin
        );
        // The compressed form is accepted as input too.
        let compressed_input = serde_json::json!({
            "key": format!("PUB_TR_0x{compressed}"),
            "sig": format!("SIG_TR_0x{sig}"),
        });
        assert_eq!(
            json_to_bin(entry, "row", &compressed_input.to_string(), &cancel).unwrap(),
            bin
        );
        let off_curve = format!("\"PUB_TR_04{}\"", "ff".repeat(64));
        assert!(json_to_bin(entry, "public_key", &off_curve, &cancel).is_err());
    }

    /// Issue #7: Spring 1.2.2 value format parity for hex casing, int64/uint64 thresholds,
    /// float32/float64 fixed-17 strings, and legacy `EOS...` K1 public keys.
    #[test]
    fn empty_struct_does_not_decode_like_spring() {
        let abi = abi_bin(
            r#"{
                "version": "eosio::abi/1.1",
                "structs": [
                    { "name": "noargs", "base": "", "fields": [] },
                    { "name": "wrapper", "base": "", "fields": [
                        { "name": "inner", "type": "noargs" }
                    ]}
                ]
            }"#,
        );
        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let entry = abis
            .handle(name("app.qudo"), || Some(abi))
            .unwrap()
            .unwrap();
        assert!(bin_to_json_value(entry, "noargs", &[], &cancel).is_err());
        assert!(bin_to_json_value(entry, "wrapper", &[], &cancel).is_err());
    }

    #[test]
    fn issue7_spring_value_format_parity() {
        let abi = abi_bin(
            r#"{
                "version": "eosio::abi/1.1",
                "types": [
                    { "new_type_name": "hash_t", "type": "checksum256" }
                ],
                "structs": [
                    { "name": "parity_row", "base": "", "fields": [
                        { "name": "raw", "type": "bytes" },
                        { "name": "h160", "type": "checksum160" },
                        { "name": "h256", "type": "hash_t" },
                        { "name": "h512", "type": "checksum512" },
                        { "name": "f128", "type": "float128" },
                        { "name": "note", "type": "string" },
                        { "name": "i_small_neg", "type": "int64" },
                        { "name": "i_small_pos", "type": "int64" },
                        { "name": "i_large_neg", "type": "int64" },
                        { "name": "i_large_pos", "type": "int64" },
                        { "name": "u_small", "type": "uint64" },
                        { "name": "u_large", "type": "uint64" },
                        { "name": "f32_val", "type": "float32" },
                        { "name": "f64_val", "type": "float64" },
                        { "name": "pk", "type": "public_key" }
                    ]}
                ],
                "actions": [],
                "tables": [],
                "ricardian_clauses": [],
                "error_messages": [],
                "abi_extensions": [],
                "variants": []
            }"#,
        );

        let mut bin = Vec::new();
        bin.extend_from_slice(&[3, 0xde, 0xad, 0xbe]); // bytes
        bin.extend_from_slice(&[0xab; 20]); // checksum160
        bin.extend_from_slice(&[0xcd; 32]); // checksum256 (typedef)
        bin.extend_from_slice(&[0xef; 64]); // checksum512
        bin.extend_from_slice(&[0xfe; 16]); // float128
        let note = "DEADBEEF_PreserveCase";
        bin.push(note.len() as u8);
        bin.extend_from_slice(note.as_bytes());
        bin.extend_from_slice(&(-4_294_967_295_i64).to_le_bytes()); // i_small_neg (boundary)
        bin.extend_from_slice(&4_294_967_295_i64.to_le_bytes()); // i_small_pos (boundary)
        bin.extend_from_slice(&(-4_294_967_296_i64).to_le_bytes()); // i_large_neg
        bin.extend_from_slice(&4_294_967_296_i64.to_le_bytes()); // i_large_pos
        bin.extend_from_slice(&4_294_967_295_u64.to_le_bytes()); // u_small (boundary)
        bin.extend_from_slice(&4_294_967_296_u64.to_le_bytes()); // u_large
        bin.extend_from_slice(&1.5_f32.to_le_bytes()); // f32_val
        // f64_val: a Telos producer's `total_votes`, which a parser that is not correctly
        // rounded reads back one ulp high.
        bin.extend_from_slice(&f64::from_bits(0x421e_0f6c_ad92_2e01).to_le_bytes());
        // K1 public key: variant 0 + 33-byte compressed secp256k1 generator point G
        bin.push(0);
        bin.extend_from_slice(&[
            0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce,
            0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81,
            0x5b, 0x16, 0xf8, 0x17, 0x98,
        ]);

        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let entry = abis.handle(name("parity"), || Some(abi)).unwrap().unwrap();
        let val = bin_to_json_value(entry, "parity_row", &bin, &cancel).unwrap();

        // 7a: lowercase hex on bytes/checksums/float128, untouched string casing.
        assert_eq!(val["raw"], "deadbe");
        assert_eq!(val["h160"], "ab".repeat(20));
        assert_eq!(val["h256"], "cd".repeat(32));
        assert_eq!(val["h512"], "ef".repeat(64));
        assert_eq!(val["f128"], "fe".repeat(16));
        assert_eq!(val["note"], "DEADBEEF_PreserveCase");

        // 7b: int64/uint64 32-bit stringify threshold + float32/float64 fixed-17 strings.
        assert_eq!(val["i_small_neg"], serde_json::json!(-4_294_967_295_i64));
        assert_eq!(val["i_small_pos"], serde_json::json!(4_294_967_295_i64));
        assert_eq!(val["i_large_neg"], serde_json::json!("-4294967296"));
        assert_eq!(val["i_large_pos"], serde_json::json!("4294967296"));
        assert_eq!(val["u_small"], serde_json::json!(4_294_967_295_u64));
        assert_eq!(val["u_large"], serde_json::json!("4294967296"));
        assert_eq!(val["f32_val"], serde_json::json!("1.50000000000000000"));
        assert_eq!(
            val["f64_val"],
            serde_json::json!("32276949860.54492568969726562")
        );

        // 7c: K1 public_key emits legacy `EOS...` matching Spring 1.2.2 `public_key::to_string`.
        let pk = val["pk"].as_str().expect("pk string");
        assert!(
            pk.starts_with("EOS"),
            "expected legacy EOS prefix, got {pk}"
        );
    }

    /// Spring `abi_serializer.cpp` registers `"bool"` via `pack_unpack<uint8_t>()`, emitting
    /// JSON integer `0` / `1` on decode while accepting both `0`/`1` and `false`/`true` on encode.
    #[test]
    fn spring_bool_decodes_to_uint8_and_encodes_both_bool_and_int() {
        let abi = abi_bin(
            r#"{
                "version": "eosio::abi/1.1",
                "types": [
                    { "new_type_name": "flag_t", "type": "bool" }
                ],
                "structs": [
                    { "name": "base_flags", "base": "", "fields": [
                        { "name": "base_active", "type": "bool" }
                    ]},
                    { "name": "bool_row", "base": "base_flags", "fields": [
                        { "name": "is_active", "type": "bool" },
                        { "name": "is_proxy", "type": "bool" },
                        { "name": "aliased", "type": "flag_t" },
                        { "name": "opt_true", "type": "bool?" },
                        { "name": "opt_none", "type": "bool?" },
                        { "name": "flags", "type": "bool[]" },
                        { "name": "pair", "type": "bool[2]" },
                        { "name": "choice", "type": "bool_or_u32" },
                        { "name": "ext_flag", "type": "bool$" }
                    ]}
                ],
                "actions": [],
                "tables": [],
                "ricardian_clauses": [],
                "error_messages": [],
                "abi_extensions": [],
                "variants": [
                    { "name": "bool_or_u32", "types": ["bool", "uint32"] }
                ]
            }"#,
        );

        let bin = vec![
            1, // base_active = true
            1, // is_active = true
            0, // is_proxy = false
            1, // aliased = true
            1, 1, // opt_true = Some(true)
            0, // opt_none = None
            2, 0, 1, // flags = [false, true]
            1, 0, // pair = [true, false]
            0, 1, // choice = ["bool", true]
            1, // ext_flag = true
        ];

        let cancel = AtomicBool::new(false);
        let mut abis = RequestAbis::new(Some(15), DEFAULT_CHAIN_TIMING, &cancel);
        let entry = abis.handle(name("eosio"), || Some(abi)).unwrap().unwrap();

        let decoded = bin_to_json_value(entry, "bool_row", &bin, &cancel).unwrap();
        assert_eq!(decoded["base_active"], serde_json::json!(1));
        assert_eq!(decoded["is_active"], serde_json::json!(1));
        assert_eq!(decoded["is_proxy"], serde_json::json!(0));
        assert_eq!(decoded["aliased"], serde_json::json!(1));
        assert_eq!(decoded["opt_true"], serde_json::json!(1));
        assert_eq!(decoded["opt_none"], serde_json::Value::Null);
        assert_eq!(decoded["flags"], serde_json::json!([0, 1]));
        assert_eq!(decoded["pair"], serde_json::json!([1, 0]));
        assert_eq!(decoded["choice"], serde_json::json!(["bool", 1]));
        assert_eq!(decoded["ext_flag"], serde_json::json!(1));
        // Strictly JSON numbers (not JSON booleans).
        assert!(decoded["is_active"].is_u64());
        assert!(decoded["is_proxy"].is_u64());

        // Round-trip `0`/`1` decoded JSON back to binary.
        let reencoded_from_ints =
            json_to_bin(entry, "bool_row", &decoded.to_string(), &cancel).unwrap();
        assert_eq!(reencoded_from_ints, bin);

        // Encoding with JSON `true`/`false` produces the exact same binary.
        let json_bools = serde_json::json!({
            "base_active": true,
            "is_active": true,
            "is_proxy": false,
            "aliased": true,
            "opt_true": true,
            "opt_none": null,
            "flags": [false, true],
            "pair": [true, false],
            "choice": ["bool", true],
            "ext_flag": true
        });
        let encoded_from_bools =
            json_to_bin(entry, "bool_row", &json_bools.to_string(), &cancel).unwrap();
        assert_eq!(encoded_from_bools, bin);

        // Top-level `"bool"` encode/decode works for both `0`/`1` and `false`/`true`.
        assert_eq!(
            bin_to_json_value(entry, "bool", &[0], &cancel).unwrap(),
            serde_json::json!(0)
        );
        assert_eq!(
            bin_to_json_value(entry, "bool", &[1], &cancel).unwrap(),
            serde_json::json!(1)
        );
        assert_eq!(json_to_bin(entry, "bool", "0", &cancel).unwrap(), vec![0]);
        assert_eq!(json_to_bin(entry, "bool", "1", &cancel).unwrap(), vec![1]);
        assert_eq!(
            json_to_bin(entry, "bool", "false", &cancel).unwrap(),
            vec![0]
        );
        assert_eq!(
            json_to_bin(entry, "bool", "true", &cancel).unwrap(),
            vec![1]
        );
        // Out-of-range integer is rejected.
        assert!(json_to_bin(entry, "bool", "2", &cancel).is_err());
    }
}

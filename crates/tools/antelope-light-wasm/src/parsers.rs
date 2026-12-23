//! Pure-Rust bounded parsers for Spring v8 portable snapshot prefixes, raw `fc::raw`
//! `signed_block` payloads (`/v1/chain/get_raw_block`), Spring JSON block headers
//! (`/v1/chain/get_block_header` & `/v1/chain/get_block`), and [`TimingSpec`] presets.
//!
//! Zero filesystem or network dependencies — compiles identically on native and
//! `wasm32-unknown-unknown`.

use std::str::FromStr;

use antelope_crypto::base58_decode;
use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, Extension, FcDecode, FcReader, Name, SignedBlockHeader,
    TimingSpec, TransactionReceipt, WireSignature, WireWebAuthnSignature,
};
use serde::Deserialize;
use serde_json::Value;

/// Spring portable snapshot file magic (`0x30510550`, `snapshot.hpp`).
pub const SPRING_SNAPSHOT_MAGIC: u32 = 0x3051_0550;

/// Spring portable snapshot binary framing version (`1`).
pub const SPRING_SNAPSHOT_FORMAT_VERSION: u32 = 1;

/// Minimum supported Savanna portable snapshot schema version (`8`).
pub const SPRING_SNAPSHOT_VERSION_V8: u32 = 8;

/// Hard upper bound on `eosio::chain::block_state` section payload (`16 MiB`).
const MAX_BLOCK_STATE_SECTION_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound on a single raw `signed_block` buffer (`16 MiB`).
const MAX_SIGNED_BLOCK_BYTES: usize = 16 * 1024 * 1024;

/// Maximum accepted Base58 input length (`64 KiB`).
const MAX_BASE58_INPUT_LEN: usize = 64 * 1024;

/// Extracts the raw `eosio::chain::block_state` section payload from an uncompressed Spring v8
/// portable snapshot (or a leading snapshot prefix buffer containing at least sections 1 & 2).
///
/// Explicitly rejects v7 and older pre-Savanna snapshots.
pub fn extract_v8_block_state_section(snapshot_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if snapshot_bytes.len() < 8 {
        return Err(format!(
            "snapshot prefix too short ({} bytes, need >= 8)",
            snapshot_bytes.len()
        ));
    }
    let magic = u32::from_le_bytes(
        snapshot_bytes[0..4]
            .try_into()
            .map_err(|_| "short snapshot magic")?,
    );
    if magic != SPRING_SNAPSHOT_MAGIC {
        return Err(format!(
            "invalid Spring snapshot magic 0x{magic:08x} (expected 0x{SPRING_SNAPSHOT_MAGIC:08x}; decompress .zst/.gz first)"
        ));
    }
    let file_fmt = u32::from_le_bytes(
        snapshot_bytes[4..8]
            .try_into()
            .map_err(|_| "short snapshot format version")?,
    );
    if file_fmt != SPRING_SNAPSHOT_FORMAT_VERSION {
        return Err(format!(
            "unsupported snapshot file format version {file_fmt} (expected {SPRING_SNAPSHOT_FORMAT_VERSION})"
        ));
    }

    let mut pos = 8usize;
    let mut verified_v8 = false;

    while pos < snapshot_bytes.len() {
        if snapshot_bytes.len() - pos < 8 {
            return Err(format!("truncated snapshot section size at offset {pos}"));
        }
        let section_size = u64::from_le_bytes(
            snapshot_bytes[pos..pos + 8]
                .try_into()
                .map_err(|_| "short section_size")?,
        );
        pos += 8;
        if section_size == u64::MAX {
            break;
        }
        if section_size < 10 {
            return Err(format!(
                "malformed snapshot section size {section_size} at offset {pos}"
            ));
        }
        if snapshot_bytes.len() - pos < 8 {
            return Err(format!(
                "truncated snapshot section row count at offset {pos}"
            ));
        }
        let rows = u64::from_le_bytes(
            snapshot_bytes[pos..pos + 8]
                .try_into()
                .map_err(|_| "short section rows")?,
        );
        pos += 8;

        // Read NUL-terminated section name bounded to 256 bytes.
        let name_start = pos;
        let name_limit = (pos + 256).min(snapshot_bytes.len());
        let nul_rel = snapshot_bytes[name_start..name_limit]
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| format!("unterminated snapshot section name at offset {name_start}"))?;
        let name = core::str::from_utf8(&snapshot_bytes[name_start..name_start + nul_rel])
            .map_err(|e| format!("non-UTF8 snapshot section name at offset {name_start}: {e}"))?;
        pos = name_start + nul_rel + 1;

        let header_bytes = 8u64 + (nul_rel as u64) + 1;
        if section_size < header_bytes {
            return Err(format!(
                "snapshot section '{name}' size {section_size} < header bytes {header_bytes}"
            ));
        }
        let payload_len_u64 = section_size - header_bytes;
        let payload_len = usize::try_from(payload_len_u64).map_err(|_| {
            format!("snapshot section '{name}' length {payload_len_u64} overflows usize")
        })?;

        if name == "eosio::chain::chain_snapshot_header" {
            if rows != 1 || payload_len != 4 {
                return Err(format!(
                    "malformed chain_snapshot_header (rows={rows}, payload_len={payload_len})"
                ));
            }
            if snapshot_bytes.len() - pos < 4 {
                return Err("truncated chain_snapshot_header payload".into());
            }
            let version = u32::from_le_bytes(
                snapshot_bytes[pos..pos + 4]
                    .try_into()
                    .map_err(|_| "short chain_snapshot_header version")?,
            );
            if version < SPRING_SNAPSHOT_VERSION_V8 {
                return Err(format!(
                    "unsupported legacy snapshot version v{version}: Savanna light client requires Spring v8 snapshot"
                ));
            }
            if version != SPRING_SNAPSHOT_VERSION_V8 {
                return Err(format!(
                    "unsupported snapshot version v{version} (expected v{SPRING_SNAPSHOT_VERSION_V8})"
                ));
            }
            verified_v8 = true;
            pos += 4;
            continue;
        }

        if name == "eosio::chain::block_state" {
            if !verified_v8 {
                return Err(
                    "encountered eosio::chain::block_state before verified v8 chain_snapshot_header"
                        .into(),
                );
            }
            if payload_len > MAX_BLOCK_STATE_SECTION_BYTES {
                return Err(format!(
                    "block_state section length {payload_len} exceeds safety cap {MAX_BLOCK_STATE_SECTION_BYTES}"
                ));
            }
            if snapshot_bytes.len() - pos < payload_len {
                return Err(format!(
                    "truncated eosio::chain::block_state section: need {payload_len} bytes, only {} available in prefix",
                    snapshot_bytes.len() - pos
                ));
            }
            return Ok(snapshot_bytes[pos..pos + payload_len].to_vec());
        }

        // Skip any other leading section before `block_state`.
        if snapshot_bytes.len() - pos < payload_len {
            return Err(format!(
                "truncated snapshot section '{name}' while searching for eosio::chain::block_state"
            ));
        }
        pos += payload_len;
    }

    Err("eosio::chain::block_state section not found in snapshot buffer".into())
}

/// Decodes a raw `fc::raw`-encoded Spring `signed_block` (as returned by `/v1/chain/get_raw_block`
/// or P2P `signed_block_message`) into `(SignedBlockHeader, Vec<Extension>, tx_count)`.
pub fn decode_signed_block_header_and_extensions(
    raw_block: &[u8],
) -> Result<(SignedBlockHeader, Vec<Extension>, u32), String> {
    if raw_block.is_empty() || raw_block.len() > MAX_SIGNED_BLOCK_BYTES {
        return Err(format!(
            "raw signed_block length {} out of bounds (1..={MAX_SIGNED_BLOCK_BYTES})",
            raw_block.len()
        ));
    }
    let mut reader = FcReader::new(raw_block);
    let header = SignedBlockHeader::fc_decode(&mut reader)
        .map_err(|e| format!("failed decoding SignedBlockHeader: {e}"))?;
    let transactions = Vec::<TransactionReceipt>::fc_decode(&mut reader)
        .map_err(|e| format!("failed decoding signed_block transactions: {e}"))?;
    let tx_count = u32::try_from(transactions.len())
        .map_err(|_| format!("transaction count {} overflows u32", transactions.len()))?;
    let block_extensions = Vec::<Extension>::fc_decode(&mut reader)
        .map_err(|e| format!("failed decoding block_extensions: {e}"))?;
    if reader.remaining() != 0 {
        return Err(format!(
            "raw signed_block has {} unexpected trailing bytes",
            reader.remaining()
        ));
    }
    Ok((header, block_extensions, tx_count))
}

/// Parses a timing specification from optional JSON or preset string:
/// - `None` or `"500ms"` / `"vaulta"` / `"telos"` / `"jungle4"` -> `TimingSpec::ANTELOPE_500MS`
/// - `"200ms"` / `"alcor"` -> `TimingSpec { block_interval_ms: 200, blocks_per_round: 30, epoch_ms: 946_684_800_000 }`
/// - JSON object `{ "block_interval_ms": 500, "blocks_per_round": 12, "epoch_ms": 946684800000 }`
pub fn parse_timing_spec(raw: Option<&str>) -> Result<TimingSpec, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(TimingSpec::ANTELOPE_500MS);
    };
    match s.to_ascii_lowercase().as_str() {
        "500ms" | "antelope" | "vaulta" | "eos" | "telos" | "telos-testnet" | "jungle4" | "wax" => {
            return Ok(TimingSpec::ANTELOPE_500MS);
        }
        "200ms" | "alcor" | "alcor-testnet" => {
            return Ok(TimingSpec {
                block_interval_ms: 200,
                blocks_per_round: 30,
                epoch_ms: TimingSpec::ANTELOPE_500MS.epoch_ms,
            });
        }
        _ => {}
    }

    #[derive(Deserialize)]
    struct TimingSpecInput {
        block_interval_ms: u64,
        blocks_per_round: u32,
        #[serde(default)]
        epoch_ms: Option<i64>,
    }

    let parsed: TimingSpecInput =
        serde_json::from_str(s).map_err(|e| format!("invalid timing_spec JSON '{s}': {e}"))?;
    if parsed.block_interval_ms == 0 || parsed.blocks_per_round == 0 {
        return Err("timing_spec block_interval_ms and blocks_per_round must be > 0".into());
    }
    Ok(TimingSpec {
        block_interval_ms: parsed.block_interval_ms,
        blocks_per_round: parsed.blocks_per_round,
        epoch_ms: parsed
            .epoch_ms
            .unwrap_or(TimingSpec::ANTELOPE_500MS.epoch_ms),
    })
}

/// Parses a Spring JSON response from `/v1/chain/get_block_header` (`include_extensions: true`),
/// `/v1/chain/get_block`, or `/v1/chain/get_raw_block` into `(SignedBlockHeader, Vec<Extension>, Option<u32>)`.
pub fn parse_rpc_block_json(
    val: &Value,
    timing: &TimingSpec,
) -> Result<(SignedBlockHeader, Vec<Extension>, Option<u32>), String> {
    // Support flat `get_block` / `get_raw_block`, Spring `get_block_header` (`signed_block_header`),
    // and nested `{ header: { ... }, block_extensions: [...] }` objects.
    let header_obj = val
        .get("signed_block_header")
        .or_else(|| val.get("header"))
        .filter(|v| v.is_object())
        .unwrap_or(val);
    let sbh = parse_signed_block_header_json(header_obj, timing)?;
    let block_extensions =
        parse_extensions_json(val.get("block_extensions").unwrap_or(&Value::Null))?;
    let tx_count = val
        .get("transactions")
        .and_then(Value::as_array)
        .and_then(|arr| u32::try_from(arr.len()).ok());
    Ok((sbh, block_extensions, tx_count))
}

/// Parses a Spring JSON `signed_block_header` object into [`SignedBlockHeader`].
pub fn parse_signed_block_header_json(
    val: &Value,
    timing: &TimingSpec,
) -> Result<SignedBlockHeader, String> {
    let ts_str = val
        .get("timestamp")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string 'timestamp' in block JSON".to_owned())?;
    let timestamp = parse_iso8601_to_slot(ts_str, timing)?;

    let producer_str = val
        .get("producer")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string 'producer' in block JSON".to_owned())?;
    let producer = Name::from_str(producer_str)
        .map_err(|e| format!("invalid producer name '{producer_str}': {e}"))?;

    let confirmed = u16::try_from(
        val.get("confirmed")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing u16 'confirmed' in block JSON".to_owned())?,
    )
    .map_err(|_| "confirmed overflows u16".to_owned())?;

    let previous = parse_checksum_field(val, "previous")?;
    let transaction_mroot = parse_checksum_field(val, "transaction_mroot")?;
    let action_mroot = parse_checksum_field(val, "action_mroot")?;

    let schedule_version = u32::try_from(
        val.get("schedule_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing u32 'schedule_version' in block JSON".to_owned())?,
    )
    .map_err(|_| "schedule_version overflows u32".to_owned())?;

    if let Some(np) = val.get("new_producers")
        && !np.is_null()
    {
        return Err("unexpected non-null legacy new_producers on Savanna block JSON".into());
    }

    let header_extensions =
        parse_extensions_json(val.get("header_extensions").unwrap_or(&Value::Null))?;

    let sig_str = val
        .get("producer_signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'producer_signature' in block JSON".to_owned())?;
    let producer_signature = parse_antelope_signature_str(sig_str)?;

    Ok(SignedBlockHeader {
        header: BlockHeader {
            timestamp,
            producer,
            confirmed,
            previous,
            transaction_mroot,
            action_mroot,
            schedule_version,
            new_producers: None,
            header_extensions,
        },
        producer_signature,
    })
}

fn parse_checksum_field(val: &Value, field: &str) -> Result<Checksum256, String> {
    let hex_str = val
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing hex string '{field}' in block JSON"))?;
    Checksum256::from_str(hex_str).map_err(|e| format!("invalid hex in '{field}': {e}"))
}

fn parse_extensions_json(val: &Value) -> Result<Vec<Extension>, String> {
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| "expected array for extensions".to_owned())?;
    let mut out = Vec::with_capacity(arr.len().min(1024));
    for item in arr {
        let (id_u64, hex_data) = if let Some(pair) = item.as_array() {
            if pair.len() != 2 {
                return Err("expected 2-element [id, hex] extension tuple".into());
            }
            let id = pair[0]
                .as_u64()
                .ok_or_else(|| "extension id is not integer".to_owned())?;
            let hex_s = pair[1]
                .as_str()
                .ok_or_else(|| "extension data is not hex string".to_owned())?;
            (id, hex_s)
        } else if let Some(obj) = item.as_object() {
            let id = obj
                .get("type")
                .or_else(|| obj.get("first"))
                .and_then(Value::as_u64)
                .ok_or_else(|| "extension object missing numeric 'type'".to_owned())?;
            let hex_s = obj
                .get("data")
                .or_else(|| obj.get("second"))
                .and_then(Value::as_str)
                .ok_or_else(|| "extension object missing string 'data'".to_owned())?;
            (id, hex_s)
        } else {
            return Err("unsupported JSON extension entry".into());
        };
        let kind = u16::try_from(id_u64).map_err(|_| "extension id overflows u16".to_owned())?;
        let data = hex::decode(hex_data).map_err(|e| format!("invalid hex in extension: {e}"))?;
        out.push(Extension { kind, data });
    }
    Ok(out)
}

/// Parses a Spring ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmm`) into [`BlockSlot`].
pub fn parse_iso8601_to_slot(ts: &str, timing: &TimingSpec) -> Result<BlockSlot, String> {
    let s = ts.trim_end_matches('Z');
    let (date_part, time_part) = s
        .split_once('T')
        .ok_or_else(|| format!("invalid ISO-8601 timestamp '{ts}'"))?;
    let mut d_it = date_part.split('-');
    let year: i64 = d_it
        .next()
        .ok_or_else(|| format!("missing year in '{ts}'"))?
        .parse()
        .map_err(|e| format!("invalid year in '{ts}': {e}"))?;
    let month: u32 = d_it
        .next()
        .ok_or_else(|| format!("missing month in '{ts}'"))?
        .parse()
        .map_err(|e| format!("invalid month in '{ts}': {e}"))?;
    let day: u32 = d_it
        .next()
        .ok_or_else(|| format!("missing day in '{ts}'"))?
        .parse()
        .map_err(|e| format!("invalid day in '{ts}': {e}"))?;

    let (hms_part, frac_part) = match time_part.split_once('.') {
        Some((h, f)) => (h, f),
        None => (time_part, "0"),
    };
    let mut t_it = hms_part.split(':');
    let hour: i64 = t_it
        .next()
        .ok_or_else(|| format!("missing hour in '{ts}'"))?
        .parse()
        .map_err(|e| format!("invalid hour in '{ts}': {e}"))?;
    let minute: i64 = t_it
        .next()
        .ok_or_else(|| format!("missing minute in '{ts}'"))?
        .parse()
        .map_err(|e| format!("invalid minute in '{ts}': {e}"))?;
    let second: i64 = t_it
        .next()
        .ok_or_else(|| format!("missing second in '{ts}'"))?
        .parse()
        .map_err(|e| format!("invalid second in '{ts}': {e}"))?;

    let mut ms_str = frac_part.as_bytes().to_vec();
    while ms_str.len() < 3 {
        ms_str.push(b'0');
    }
    let ms: i64 = core::str::from_utf8(&ms_str[..3])
        .map_err(|e| format!("invalid fractional seconds in '{ts}': {e}"))?
        .parse()
        .map_err(|e| format!("invalid fractional seconds in '{ts}': {e}"))?;

    let days = days_from_civil(year, month, day);
    let unix_ms = days
        .checked_mul(86_400_000)
        .and_then(|v| v.checked_add(hour * 3_600_000 + minute * 60_000 + second * 1_000 + ms))
        .ok_or_else(|| format!("timestamp overflow for '{ts}'"))?;

    let diff_ms = unix_ms
        .checked_sub(timing.epoch_ms)
        .ok_or_else(|| format!("timestamp '{ts}' predates chain epoch"))?;
    let interval = i64::try_from(timing.block_interval_ms)
        .map_err(|_| "block_interval_ms overflows i64".to_owned())?;
    if interval <= 0 {
        return Err("block_interval_ms must be > 0".into());
    }
    if diff_ms < 0 || diff_ms % interval != 0 {
        return Err(format!(
            "timestamp '{ts}' is not aligned to {}ms slot boundary",
            timing.block_interval_ms
        ));
    }
    let slot =
        u32::try_from(diff_ms / interval).map_err(|_| format!("slot overflows u32 for '{ts}'"))?;
    Ok(BlockSlot::new(slot))
}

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

/// Decodes a Spring `SIG_K1_...`, `SIG_R1_...`, or `SIG_WA_...` Base58Check string into
/// [`WireSignature`].
pub fn parse_antelope_signature_str(s: &str) -> Result<WireSignature, String> {
    if s.len() > MAX_BASE58_INPUT_LEN {
        return Err(format!(
            "signature string length {} exceeds limit {MAX_BASE58_INPUT_LEN}",
            s.len()
        ));
    }
    if let Some(b58) = s.strip_prefix("SIG_K1_") {
        let raw = base58_decode(b58).map_err(|e| format!("invalid SIG_K1 Base58: {e}"))?;
        if raw.len() != 69 {
            return Err(format!("SIG_K1 decoded length {} != 69", raw.len()));
        }
        let mut sig = [0u8; 65];
        sig.copy_from_slice(&raw[..65]);
        return Ok(WireSignature::K1(sig));
    }
    if let Some(b58) = s.strip_prefix("SIG_R1_") {
        let raw = base58_decode(b58).map_err(|e| format!("invalid SIG_R1 Base58: {e}"))?;
        if raw.len() != 69 {
            return Err(format!("SIG_R1 decoded length {} != 69", raw.len()));
        }
        let mut sig = [0u8; 65];
        sig.copy_from_slice(&raw[..65]);
        return Ok(WireSignature::R1(sig));
    }
    if let Some(b58) = s.strip_prefix("SIG_WA_") {
        let raw = base58_decode(b58).map_err(|e| format!("invalid SIG_WA Base58: {e}"))?;
        if raw.len() <= 4 {
            return Err("SIG_WA payload too short".into());
        }
        let body = &raw[..raw.len() - 4];
        let mut reader = FcReader::new(body);
        let wa = WireWebAuthnSignature::fc_decode(&mut reader)
            .map_err(|e| format!("invalid SIG_WA payload: {e}"))?;
        if reader.remaining() != 0 {
            return Err("trailing bytes in SIG_WA payload".into());
        }
        return Ok(WireSignature::WebAuthn(wa));
    }
    // Alcor `EM` / `ED` signatures in alcor-chain's Spring form (`SIG_EM_0x<hex>`,
    // `SIG_ED_<base58>`).
    if let Some(body) = s.strip_prefix("SIG_EM_") {
        let sig = antelope_crypto::alcor_strings::parse_em_signature_body(body)
            .map_err(|e| format!("invalid SIG_EM: {e}"))?;
        return Ok(WireSignature::Em(sig));
    }
    if let Some(body) = s.strip_prefix("SIG_ED_") {
        let sig = antelope_crypto::alcor_strings::parse_ed_body(body, "ED signature")
            .map_err(|e| format!("invalid SIG_ED: {e}"))?;
        return Ok(WireSignature::Ed(sig));
    }
    if let Some(body) = s.strip_prefix("SIG_TR_") {
        let sig = antelope_crypto::alcor_strings::parse_em_signature_body(body)
            .map_err(|e| format!("invalid SIG_TR: {e}"))?;
        return Ok(WireSignature::Tr(sig));
    }
    Err(format!(
        "unsupported signature format '{s}' (expected SIG_K1_, SIG_R1_, SIG_WA_, SIG_EM_, SIG_ED_, or SIG_TR_)"
    ))
}

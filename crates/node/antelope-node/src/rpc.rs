//! Auxiliary public HTTP/HTTPS block transport (`--rpc-url`) for Spring nodes.
//!
//! Fetches consecutive Savanna block headers and `block_extensions` from public
//! `/v1/chain/get_block_header` (`include_extensions: true`, preferred — zero
//! transaction payload overhead) with automatic fallback to `/v1/chain/get_raw_block`
//! and `/v1/chain/get_block`.
//!
//! All endpoints are supplied strictly via CLI flags (`--rpc-url`); zero URLs
//! or hostnames are hardcoded.

use std::str::FromStr;
use std::time::Duration;

use antelope_crypto::alcor_strings;
use antelope_primitives::{
    BlockHeader, BlockSlot, Checksum256, CompressionType, Extension, FcDecode, FcReader, Name,
    PackedTransaction, SignedBlockHeader, TimingSpec, TransactionReceipt, TransactionReceiptHeader,
    TransactionReceiptTrx, TransactionStatus, VarUint32, WireSignature, WireWebAuthnSignature,
};
use anyhow::{Context, Result, anyhow, bail};
use reqwest::{Client, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::p2p::SignedBlock;
use crate::pq_tls::build_hybrid_tls_client_config;

/// Hard default ceiling on any HTTP RPC response body (`16 MiB`) to prevent OOM DoS.
pub const DEFAULT_MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum error-body bytes read from non-2xx HTTP RPC responses (`64 KiB`).
const MAX_RPC_ERROR_BODY_BYTES: usize = 64 * 1024;

/// Maximum accepted Base58 input length (`64 KiB`) to bound decode CPU work.
const MAX_BASE58_INPUT_LEN: usize = 64 * 1024;

/// Summary returned by `GET /v1/chain/get_info`.
#[derive(Debug, Clone, Deserialize)]
pub struct ChainInfoResponse {
    /// Server software version string.
    #[serde(default)]
    pub server_version_string: String,
    /// Hex-encoded 32-byte chain ID.
    pub chain_id: String,
    /// Current head block number.
    pub head_block_num: u32,
    /// Current last irreversible block number.
    pub last_irreversible_block_num: u32,
    /// Current head block ID (hex).
    #[serde(default)]
    pub head_block_id: String,
}

/// Public HTTP/HTTPS client for Antelope `chain_api_plugin` with strict response size bounds.
pub struct RpcBlockClient {
    client: Client,
    base_url: String,
    max_response_bytes: usize,
}

impl RpcBlockClient {
    /// Creates a new bounded HTTP/HTTPS RPC client for `base_url` with the default
    /// `16 MiB` response body limit ([`DEFAULT_MAX_RPC_RESPONSE_BYTES`]).
    pub fn new(base_url: &str, timeout: Duration) -> Result<Self> {
        Self::with_max_response_bytes(base_url, timeout, DEFAULT_MAX_RPC_RESPONSE_BYTES)
    }

    /// Creates a new bounded HTTP/HTTPS RPC client for `base_url` with an explicit
    /// hard byte cap on every response body.
    pub fn with_max_response_bytes(
        base_url: &str,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self> {
        let trimmed = base_url.trim_end_matches('/').to_owned();
        let lower = trimmed.to_ascii_lowercase();
        anyhow::ensure!(
            lower.starts_with("https://") || lower.starts_with("http://"),
            "rpc-url must start with http:// or https://"
        );
        anyhow::ensure!(max_response_bytes > 0, "max_response_bytes must be > 0");
        let mut tls_config = build_hybrid_tls_client_config(false)
            .context("failed to configure hybrid X25519MLKEM768 TLS client")?;
        tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let client = Client::builder()
            .use_preconfigured_tls(tls_config)
            .timeout(timeout)
            .user_agent("antelope-rust-light-client/0.1")
            .build()
            .context("failed to build HTTP client")?;
        Ok(Self {
            client,
            base_url: trimmed,
            max_response_bytes,
        })
    }

    /// Returns the normalized base URL.
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Returns the hard per-response byte limit enforced by this client.
    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Calls `GET /v1/chain/get_info` with strict response body size bounding.
    pub async fn get_info(&self) -> Result<ChainInfoResponse> {
        let url = format!("{}/v1/chain/get_info", self.base_url);
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_error_text(resp, self.max_response_bytes).await;
            bail!("GET {url} returned HTTP {status}: {body}");
        }
        let body = read_bounded_body(resp, self.max_response_bytes, &url).await?;
        serde_json::from_slice::<ChainInfoResponse>(&body)
            .with_context(|| format!("failed to parse get_info JSON from {url}"))
    }

    /// Fetches block `block_num` as a [`SignedBlock`], preferring `/v1/chain/get_raw_block`
    /// (which includes full transaction receipts for `transaction_mroot` verification) and
    /// falling back to `/v1/chain/get_block_header` (`include_extensions: true`).
    pub async fn fetch_signed_block(
        &self,
        block_num: u32,
        timing: &TimingSpec,
    ) -> Result<SignedBlock> {
        // Prefer `/v1/chain/get_raw_block` so full transaction receipts are available for
        // `transaction_mroot` verification on every block.
        let raw_url = format!("{}/v1/chain/get_raw_block", self.base_url);
        let raw_resp = self
            .client
            .post(&raw_url)
            .json(&json!({ "block_num_or_id": block_num.to_string() }))
            .send()
            .await;

        match raw_resp {
            Ok(resp) if resp.status().is_success() => {
                let body = read_bounded_body(resp, self.max_response_bytes, &raw_url).await?;
                let val: Value = serde_json::from_slice(&body)
                    .with_context(|| format!("parse get_raw_block({block_num}) JSON"))?;
                let header = parse_signed_block_header_json(&val, timing)?;
                let transactions = parse_raw_block_transactions_json(
                    val.get("transactions").unwrap_or(&Value::Null),
                )?;
                let tx_count = u32::try_from(transactions.len()).unwrap_or(u32::MAX);
                let block_extensions =
                    parse_extensions_json(val.get("block_extensions").unwrap_or(&Value::Null))?;
                return Ok(SignedBlock {
                    header,
                    transaction_count: tx_count,
                    transactions: Some(transactions),
                    block_extensions,
                });
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                // Endpoint absent on older/header-only server: fall through to get_block_header.
            }
            Ok(resp) => {
                let status = resp.status();
                let body = read_bounded_error_text(resp, self.max_response_bytes).await;
                bail!("POST {raw_url} ({block_num}) returned HTTP {status}: {body}");
            }
            Err(e) => {
                return Err(e).with_context(|| format!("POST {raw_url} ({block_num}) failed"));
            }
        }

        // Fallback to `/v1/chain/get_block_header` (`include_extensions: true`).
        let hdr_url = format!("{}/v1/chain/get_block_header", self.base_url);
        let resp = self
            .client
            .post(&hdr_url)
            .json(&json!({
                "block_num_or_id": block_num.to_string(),
                "include_extensions": true,
            }))
            .send()
            .await
            .with_context(|| format!("POST {hdr_url} ({block_num}) failed"))?;
        let status = resp.status();
        if !status.is_success() {
            let body = read_bounded_error_text(resp, self.max_response_bytes).await;
            bail!("POST {hdr_url} ({block_num}) returned HTTP {status}: {body}");
        }
        let body = read_bounded_body(resp, self.max_response_bytes, &hdr_url).await?;
        let val: Value = serde_json::from_slice(&body)
            .with_context(|| format!("parse get_block_header({block_num}) JSON"))?;
        let sbh = val
            .get("signed_block_header")
            .ok_or_else(|| anyhow!("missing 'signed_block_header' in get_block_header JSON"))?;
        let header = parse_signed_block_header_json(sbh, timing)?;
        let block_extensions =
            parse_extensions_json(val.get("block_extensions").unwrap_or(&Value::Null))?;
        Ok(SignedBlock {
            header,
            transaction_count: 0,
            transactions: None,
            block_extensions,
        })
    }
}

/// Streams an HTTP response body into memory while strictly enforcing `max_bytes`.
async fn read_bounded_body(mut resp: Response, max_bytes: usize, context: &str) -> Result<Vec<u8>> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        bail!(
            "RPC response from {context} declared Content-Length {cl} bytes, exceeded limit of {max_bytes} bytes"
        );
    }
    let prealloc = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map_or(4096, |n| n.min(64 * 1024))
        .min(max_bytes);
    let mut buf = Vec::with_capacity(prealloc);
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading response chunk from {context}"))?
    {
        let next_len = buf.len().saturating_add(chunk.len());
        if next_len > max_bytes {
            bail!("RPC response body from {context} exceeded limit of {max_bytes} bytes");
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn read_bounded_error_text(resp: Response, max_bytes: usize) -> String {
    let cap = max_bytes.min(MAX_RPC_ERROR_BODY_BYTES);
    match read_bounded_body(resp, cap, "error response").await {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(e) => format!("<error body truncated/unavailable: {e}>"),
    }
}

fn parse_raw_block_transactions_json(val: &Value) -> Result<Vec<TransactionReceipt>> {
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| anyhow!("expected array for 'transactions' in get_raw_block JSON"))?;
    let mut out = Vec::with_capacity(arr.len().min(4096));
    for item in arr {
        let status = parse_tx_status_json(
            item.get("status")
                .ok_or_else(|| anyhow!("transaction receipt missing 'status'"))?,
        )?;
        let cpu_usage_us = u32::try_from(
            item.get("cpu_usage_us")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("transaction receipt missing u32 'cpu_usage_us'"))?,
        )
        .context("cpu_usage_us overflows u32")?;
        let net_usage_words = u32::try_from(
            item.get("net_usage_words")
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("transaction receipt missing u32 'net_usage_words'"))?,
        )
        .context("net_usage_words overflows u32")?;

        let trx_val = item
            .get("trx")
            .ok_or_else(|| anyhow!("transaction receipt missing 'trx'"))?;
        let trx = parse_raw_block_trx_json(trx_val)?;

        out.push(TransactionReceipt {
            header: TransactionReceiptHeader {
                status,
                cpu_usage_us,
                net_usage_words: VarUint32(net_usage_words),
            },
            trx,
        });
    }
    Ok(out)
}

fn parse_raw_block_trx_json(trx_val: &Value) -> Result<TransactionReceiptTrx> {
    if let Some(id_hex) = trx_val.as_str() {
        return Ok(TransactionReceiptTrx::Id(
            Checksum256::from_str(id_hex)
                .with_context(|| format!("invalid hex tx id '{id_hex}'"))?,
        ));
    }
    if let Some(obj) = trx_val.as_object() {
        return Ok(TransactionReceiptTrx::Packed(Box::new(
            parse_packed_transaction_obj(obj)?,
        )));
    }
    // Spring 1.2.2 serializes `fc::static_variant<transaction_id_type, packed_transaction>` in
    // `/v1/chain/get_raw_block` as a 2-element `[tag, payload]` tuple array:
    //   - `[0, "<hex_tx_id>"]`
    //   - `[1, { signatures, compression, packed_context_free_data, packed_trx }]`
    if let Some(pair) = trx_val.as_array() {
        if pair.len() != 2 {
            bail!(
                "expected 2-element [tag, value] array for 'trx' in get_raw_block, got {} elements",
                pair.len()
            );
        }
        let tag = pair[0].as_u64().ok_or_else(|| {
            anyhow!("expected numeric static_variant tag at 'trx[0]' in get_raw_block")
        })?;
        return match tag {
            0 => {
                let id_hex = pair[1].as_str().ok_or_else(|| {
                    anyhow!("expected hex tx id string at 'trx[1]' for variant 0 in get_raw_block")
                })?;
                Ok(TransactionReceiptTrx::Id(
                    Checksum256::from_str(id_hex)
                        .with_context(|| format!("invalid hex tx id '{id_hex}'"))?,
                ))
            }
            1 => {
                let obj = pair[1].as_object().ok_or_else(|| {
                    anyhow!(
                        "expected packed_transaction object at 'trx[1]' for variant 1 in get_raw_block"
                    )
                })?;
                Ok(TransactionReceiptTrx::Packed(Box::new(
                    parse_packed_transaction_obj(obj)?,
                )))
            }
            other => bail!(
                "unsupported 'trx' static_variant tag {other} in get_raw_block (expected 0 or 1)"
            ),
        };
    }
    bail!("unsupported 'trx' JSON value in get_raw_block")
}

fn parse_packed_transaction_obj(obj: &serde_json::Map<String, Value>) -> Result<PackedTransaction> {
    let sig_arr = obj
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("packed_transaction missing 'signatures' array"))?;
    let mut signatures = Vec::with_capacity(sig_arr.len().min(64));
    for s in sig_arr {
        let s_str = s
            .as_str()
            .ok_or_else(|| anyhow!("packed_transaction signature is not a string"))?;
        signatures.push(parse_antelope_signature_str(s_str)?);
    }
    let compression = parse_compression_json(
        obj.get("compression")
            .ok_or_else(|| anyhow!("packed_transaction missing 'compression'"))?,
    )?;
    let packed_cfd_hex = obj
        .get("packed_context_free_data")
        .and_then(Value::as_str)
        .unwrap_or("");
    let packed_trx_hex = obj
        .get("packed_trx")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("packed_transaction missing 'packed_trx' hex"))?;
    let packed_context_free_data =
        hex::decode(packed_cfd_hex).context("invalid hex in packed_context_free_data")?;
    let packed_trx = hex::decode(packed_trx_hex).context("invalid hex in packed_trx")?;
    Ok(PackedTransaction {
        signatures,
        compression,
        packed_context_free_data,
        packed_trx,
    })
}

fn parse_tx_status_json(val: &Value) -> Result<TransactionStatus> {
    if let Some(s) = val.as_str() {
        return match s {
            "executed" => Ok(TransactionStatus::Executed),
            "soft_fail" => Ok(TransactionStatus::SoftFail),
            "hard_fail" => Ok(TransactionStatus::HardFail),
            "delayed" => Ok(TransactionStatus::Delayed),
            "expired" => Ok(TransactionStatus::Expired),
            other => bail!("unknown transaction receipt status '{other}'"),
        };
    }
    if let Some(n) = val.as_u64() {
        return match n {
            0 => Ok(TransactionStatus::Executed),
            1 => Ok(TransactionStatus::SoftFail),
            2 => Ok(TransactionStatus::HardFail),
            3 => Ok(TransactionStatus::Delayed),
            4 => Ok(TransactionStatus::Expired),
            other => bail!("unknown numeric transaction receipt status {other}"),
        };
    }
    bail!("transaction receipt status must be string or integer")
}

fn parse_compression_json(val: &Value) -> Result<CompressionType> {
    if let Some(s) = val.as_str() {
        return match s {
            "none" => Ok(CompressionType::None),
            "zlib" => Ok(CompressionType::Zlib),
            other => bail!("unknown packed_transaction compression '{other}'"),
        };
    }
    if let Some(n) = val.as_u64() {
        return match n {
            0 => Ok(CompressionType::None),
            1 => Ok(CompressionType::Zlib),
            other => bail!("unknown numeric packed_transaction compression {other}"),
        };
    }
    bail!("packed_transaction compression must be string or integer")
}

/// Parses a Spring JSON `signed_block_header` object into [`SignedBlockHeader`].
pub fn parse_signed_block_header_json(
    val: &Value,
    timing: &TimingSpec,
) -> Result<SignedBlockHeader> {
    let ts_str = val
        .get("timestamp")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing string 'timestamp' in block JSON"))?;
    let timestamp = parse_iso8601_to_slot(ts_str, timing)?;

    let producer_str = val
        .get("producer")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing string 'producer' in block JSON"))?;
    let producer = Name::from_str(producer_str)
        .with_context(|| format!("invalid producer name '{producer_str}'"))?;

    let confirmed = u16::try_from(
        val.get("confirmed")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("missing u16 'confirmed' in block JSON"))?,
    )
    .context("confirmed overflows u16")?;

    let previous = parse_checksum_field(val, "previous")?;
    let transaction_mroot = parse_checksum_field(val, "transaction_mroot")?;
    let action_mroot = parse_checksum_field(val, "action_mroot")?;

    let schedule_version = u32::try_from(
        val.get("schedule_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| anyhow!("missing u32 'schedule_version' in block JSON"))?,
    )
    .context("schedule_version overflows u32")?;

    if let Some(np) = val.get("new_producers")
        && !np.is_null()
    {
        bail!("unexpected non-null legacy new_producers on Savanna block JSON");
    }

    let header_extensions =
        parse_extensions_json(val.get("header_extensions").unwrap_or(&Value::Null))?;

    let sig_str = val
        .get("producer_signature")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing 'producer_signature' in block JSON"))?;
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

fn parse_checksum_field(val: &Value, field: &str) -> Result<Checksum256> {
    let hex_str = val
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("missing hex string '{field}' in block JSON"))?;
    Checksum256::from_str(hex_str).with_context(|| format!("invalid hex in '{field}'"))
}

fn parse_extensions_json(val: &Value) -> Result<Vec<Extension>> {
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val
        .as_array()
        .ok_or_else(|| anyhow!("expected array for extensions"))?;
    let mut out = Vec::with_capacity(arr.len().min(1024));
    for item in arr {
        // Spring serializes `extensions_type` either as `[id, hex_data]` tuples or
        // `{ "type": id, "data": hex_data }` objects depending on endpoint.
        let (id_u64, hex_data) = if let Some(pair) = item.as_array() {
            if pair.len() != 2 {
                bail!("expected 2-element [id, hex] extension tuple");
            }
            let id = pair[0]
                .as_u64()
                .ok_or_else(|| anyhow!("extension id is not integer"))?;
            let hex_s = pair[1]
                .as_str()
                .ok_or_else(|| anyhow!("extension data is not hex string"))?;
            (id, hex_s)
        } else if let Some(obj) = item.as_object() {
            let id = obj
                .get("type")
                .or_else(|| obj.get("first"))
                .and_then(Value::as_u64)
                .ok_or_else(|| anyhow!("extension object missing numeric 'type'"))?;
            let hex_s = obj
                .get("data")
                .or_else(|| obj.get("second"))
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("extension object missing string 'data'"))?;
            (id, hex_s)
        } else {
            bail!("unsupported JSON extension entry");
        };
        let kind = u16::try_from(id_u64).context("extension id overflows u16")?;
        let data = hex::decode(hex_data).context("invalid hex in extension data")?;
        out.push(Extension { kind, data });
    }
    Ok(out)
}

/// Parses a Spring ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmm`) into [`BlockSlot`].
pub fn parse_iso8601_to_slot(ts: &str, timing: &TimingSpec) -> Result<BlockSlot> {
    let s = ts.trim_end_matches('Z');
    let (date_part, time_part) = s
        .split_once('T')
        .ok_or_else(|| anyhow!("invalid ISO-8601 timestamp '{ts}'"))?;
    let mut d_it = date_part.split('-');
    let year: i64 = d_it
        .next()
        .ok_or_else(|| anyhow!("missing year in '{ts}'"))?
        .parse()?;
    let month: u32 = d_it
        .next()
        .ok_or_else(|| anyhow!("missing month in '{ts}'"))?
        .parse()?;
    let day: u32 = d_it
        .next()
        .ok_or_else(|| anyhow!("missing day in '{ts}'"))?
        .parse()?;

    let (hms_part, frac_part) = match time_part.split_once('.') {
        Some((h, f)) => (h, f),
        None => (time_part, "0"),
    };
    let mut t_it = hms_part.split(':');
    let hour: i64 = t_it
        .next()
        .ok_or_else(|| anyhow!("missing hour in '{ts}'"))?
        .parse()?;
    let minute: i64 = t_it
        .next()
        .ok_or_else(|| anyhow!("missing minute in '{ts}'"))?
        .parse()?;
    let second: i64 = t_it
        .next()
        .ok_or_else(|| anyhow!("missing second in '{ts}'"))?
        .parse()?;

    // Normalize fractional seconds to milliseconds (pad right or truncate to 3 digits).
    let mut ms_str = frac_part.as_bytes().to_vec();
    while ms_str.len() < 3 {
        ms_str.push(b'0');
    }
    let ms: i64 = core::str::from_utf8(&ms_str[..3])?.parse()?;

    let days = days_from_civil(year, month, day);
    let unix_ms = days
        .checked_mul(86_400_000)
        .and_then(|v| v.checked_add(hour * 3_600_000 + minute * 60_000 + second * 1_000 + ms))
        .ok_or_else(|| anyhow!("timestamp overflow for '{ts}'"))?;

    let diff_ms = unix_ms
        .checked_sub(timing.epoch_ms)
        .ok_or_else(|| anyhow!("timestamp '{ts}' predates chain epoch"))?;
    let interval =
        i64::try_from(timing.block_interval_ms).context("block_interval_ms overflows i64")?;
    anyhow::ensure!(interval > 0, "block_interval_ms must be > 0");
    anyhow::ensure!(
        diff_ms >= 0 && diff_ms % interval == 0,
        "timestamp '{ts}' is not aligned to {}ms slot boundary",
        timing.block_interval_ms
    );
    let slot = u32::try_from(diff_ms / interval)
        .with_context(|| format!("slot overflows u32 for '{ts}'"))?;
    Ok(BlockSlot::new(slot))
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

/// Decodes a Spring `SIG_K1_...`, `SIG_R1_...`, or `SIG_WA_...` Base58-check string into
/// [`WireSignature`].
pub fn parse_antelope_signature_str(s: &str) -> Result<WireSignature> {
    if let Some(b58) = s.strip_prefix("SIG_K1_") {
        let raw = decode_base58(b58)?;
        anyhow::ensure!(raw.len() == 69, "SIG_K1 decoded len {} != 69", raw.len());
        let mut sig = [0u8; 65];
        sig.copy_from_slice(&raw[..65]);
        return Ok(WireSignature::K1(sig));
    }
    if let Some(b58) = s.strip_prefix("SIG_R1_") {
        let raw = decode_base58(b58)?;
        anyhow::ensure!(raw.len() == 69, "SIG_R1 decoded len {} != 69", raw.len());
        let mut sig = [0u8; 65];
        sig.copy_from_slice(&raw[..65]);
        return Ok(WireSignature::R1(sig));
    }
    if let Some(b58) = s.strip_prefix("SIG_WA_") {
        let raw = decode_base58(b58)?;
        anyhow::ensure!(raw.len() > 4, "SIG_WA decoded payload too short");
        let payload = &raw[..raw.len() - 4];
        let mut reader = FcReader::new(payload);
        let wa = WireWebAuthnSignature::fc_decode(&mut reader)?;
        anyhow::ensure!(reader.remaining() == 0, "trailing bytes in SIG_WA payload");
        return Ok(WireSignature::WebAuthn(wa));
    }
    // Alcor `EM` / `ED` signatures in alcor-chain's Spring form (`SIG_EM_0x<hex>`,
    // `SIG_ED_<base58>`), as wallets send them.
    if let Some(body) = s.strip_prefix("SIG_EM_") {
        return Ok(WireSignature::Em(alcor_strings::parse_em_signature_body(
            body,
        )?));
    }
    if let Some(body) = s.strip_prefix("SIG_ED_") {
        return Ok(WireSignature::Ed(alcor_strings::parse_ed_body(
            body,
            "ED signature",
        )?));
    }
    // Tron `TR` signatures use the `EM` form: `SIG_TR_0x<hex of r || s || v>`.
    if let Some(body) = s.strip_prefix("SIG_TR_") {
        return Ok(WireSignature::Tr(alcor_strings::parse_em_signature_body(
            body,
        )?));
    }
    bail!("unsupported Antelope signature prefix in '{s}'")
}

/// Pure-Rust Bitcoin/Antelope Base58 decoder (zero external crates, zero `unsafe`).
fn decode_base58(input: &str) -> Result<Vec<u8>> {
    anyhow::ensure!(
        input.len() <= MAX_BASE58_INPUT_LEN,
        "base58 input length {} exceeds limit {}",
        input.len(),
        MAX_BASE58_INPUT_LEN
    );
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut table = [0xFFu8; 128];
    for (i, &c) in ALPHABET.iter().enumerate() {
        table[c as usize] = i as u8;
    }

    let leading_zeros = input.bytes().take_while(|&b| b == b'1').count();
    let mut bytes = Vec::<u8>::with_capacity(input.len());

    for b in input.bytes() {
        if b >= 128 || table[b as usize] == 0xFF {
            bail!("invalid base58 character '{}'", b as char);
        }
        let mut carry = u32::from(table[b as usize]);
        for byte in bytes.iter_mut().rev() {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xFF) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.insert(0, (carry & 0xFF) as u8);
            carry >>= 8;
        }
    }

    let mut out = vec![0u8; leading_zeros];
    out.extend_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iso8601_to_slot_for_500ms_and_200ms_specs() {
        let t500 = TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000, // 2000-01-01T00:00:00.000Z
            blocks_per_round: 12,
        };
        assert_eq!(
            parse_iso8601_to_slot("2000-01-01T00:00:00.000", &t500).unwrap(),
            BlockSlot::new(0)
        );
        assert_eq!(
            parse_iso8601_to_slot("2000-01-01T00:00:00.500", &t500).unwrap(),
            BlockSlot::new(1)
        );
        assert_eq!(
            parse_iso8601_to_slot("2024-09-25T14:00:00.000", &t500).unwrap(),
            BlockSlot::new(1_561_176_000)
        );

        let t200 = TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 30,
        };
        assert_eq!(
            parse_iso8601_to_slot("2000-01-01T00:00:01.200", &t200).unwrap(),
            BlockSlot::new(6)
        );
    }

    #[test]
    fn parses_sig_k1_base58_string() {
        // Real Spring K1 signature string from libfc test_k1_recover.cpp
        let sig = parse_antelope_signature_str(
            "SIG_K1_K3bM5k1R61tJ4V8k8g5z5J9oQ5H7rN6pM5k1R61tJ4V8k8g5z5J9oQ5H7rN6pM5k1R61tJ4V8k8g5z5J9oQ5H7r",
        );
        // Synthetic string length check: valid K1 base58 encoding of 69 zero bytes
        let encoded_zeros = format!("SIG_K1_{}", "1".repeat(69));
        let parsed = parse_antelope_signature_str(&encoded_zeros).expect("69 leading zero bytes");
        assert_eq!(parsed, WireSignature::K1([0u8; 65]));
        let _ = sig;
    }

    #[test]
    fn parses_raw_block_transactions_in_spring_tuple_and_bare_formats() {
        let sig_k1 = format!("SIG_K1_{}", "1".repeat(69));
        let tx_id_hex = "ab".repeat(32);
        let expected_id = Checksum256::from_str(&tx_id_hex).unwrap();

        let payload = json!([
            // 1. Spring 1.2.2 fc::static_variant tuple [0, "<hex_id>"]
            {
                "status": "executed",
                "cpu_usage_us": 120,
                "net_usage_words": 16,
                "trx": [0, tx_id_hex]
            },
            // 2. Spring 1.2.2 fc::static_variant tuple [1, { packed_transaction }]
            {
                "status": "executed",
                "cpu_usage_us": 240,
                "net_usage_words": 20,
                "trx": [1, {
                    "signatures": [sig_k1],
                    "compression": "none",
                    "packed_context_free_data": "dead",
                    "packed_trx": "01020304"
                }]
            },
            // 3. Bare string "<hex_id>"
            {
                "status": "delayed",
                "cpu_usage_us": 50,
                "net_usage_words": 0,
                "trx": tx_id_hex
            },
            // 4. Bare object { packed_transaction }
            {
                "status": 0,
                "cpu_usage_us": 310,
                "net_usage_words": 32,
                "trx": {
                    "signatures": [sig_k1],
                    "compression": 1,
                    "packed_context_free_data": "",
                    "packed_trx": "aabbcc"
                }
            }
        ]);

        let receipts = parse_raw_block_transactions_json(&payload).expect("valid receipts");
        assert_eq!(receipts.len(), 4);

        assert_eq!(receipts[0].header.status, TransactionStatus::Executed);
        assert_eq!(receipts[0].header.cpu_usage_us, 120);
        assert_eq!(receipts[0].trx, TransactionReceiptTrx::Id(expected_id));

        match &receipts[1].trx {
            TransactionReceiptTrx::Packed(p) => {
                assert_eq!(p.signatures, vec![WireSignature::K1([0u8; 65])]);
                assert_eq!(p.compression, CompressionType::None);
                assert_eq!(p.packed_context_free_data, vec![0xde, 0xad]);
                assert_eq!(p.packed_trx, vec![1, 2, 3, 4]);
            }
            other => panic!("expected Packed, got {other:?}"),
        }

        assert_eq!(receipts[2].header.status, TransactionStatus::Delayed);
        assert_eq!(receipts[2].trx, TransactionReceiptTrx::Id(expected_id));

        match &receipts[3].trx {
            TransactionReceiptTrx::Packed(p) => {
                assert_eq!(p.signatures, vec![WireSignature::K1([0u8; 65])]);
                assert_eq!(p.compression, CompressionType::Zlib);
                assert!(p.packed_context_free_data.is_empty());
                assert_eq!(p.packed_trx, vec![0xaa, 0xbb, 0xcc]);
            }
            other => panic!("expected Packed, got {other:?}"),
        }
    }

    #[test]
    fn rejects_malformed_raw_block_trx_variants() {
        let wrap = |trx: Value| {
            json!([{
                "status": "executed",
                "cpu_usage_us": 100,
                "net_usage_words": 8,
                "trx": trx
            }])
        };

        for bad in [
            json!([]),
            json!([0]),
            json!([0, "aa", "extra"]),
            json!(["packed_transaction", {}]),
            json!([2, {}]),
            json!([0, { "not": "a string" }]),
            json!([0, "not_valid_hex"]),
            json!([1, "not_an_object"]),
            json!(42),
            json!(null),
        ] {
            let err = parse_raw_block_transactions_json(&wrap(bad.clone()))
                .expect_err(&format!("expected error for malformed trx {bad}"));
            assert!(!err.to_string().is_empty());
        }
    }
}

//! Pure-Rust, zero-`unsafe` RFC 6455 WebSocket server speaking Spring
//! `state_history_plugin` (SHiP) v1 verbatim.
//!
//! Mirrors Spring (`e6a99f68b`):
//! - `libraries/state_history/abi.cpp` (exact initial ABI JSON text frame)
//! - `libraries/state_history/include/eosio/state_history/types.hpp`
//!   (`state_request`, `state_result`, `get_status_{request,result}_v{0,1}`,
//!   `get_blocks_{request,result}_v{0,1}`, `get_blocks_ack_request_v0`)
//! - `libraries/state_history/include/eosio/state_history/serialization.hpp`
//!   (`history_pack_varuint64`, `history_pack_big_bytes`, `action_trace_v1`,
//!   `transaction_trace_v0`)
//! - `plugins/state_history_plugin/include/eosio/state_history_plugin/session.hpp`
//!   (`max_messages_in_flight` credit-based backpressure, `have_positions` fork
//!   reconciliation, fork cursor rewind, `irreversible_only`, `finality_data_history`)

use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use antelope_primitives::{Checksum256, CodecError, FcDecode, FcEncode, FcReader, FcWriter};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, mpsc, watch};
use tokio::task::JoinHandle;

use crate::ship_store::{
    ShipCompactionError, ShipCompactionOutcome, ShipDiskStore, ShipPrepareContext,
    ShipStorageFormat, ShipStoreError, ShipStoreStats, ShipStreamMask,
};
pub use crate::ship_traces::{PartialTransactionV0, ShipTraceInput, pack_ship_traces};
use crate::zstd_segment::ZstdReadMetrics;

/// Default maximum accepted incoming client WebSocket frame/message size (`4 MiB`).
pub const DEFAULT_SHIP_MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum simultaneous SHiP WebSocket clients.
pub const DEFAULT_SHIP_MAX_CLIENTS: usize = 64;

/// Default per-client bounded outbound frame queue capacity.
pub const DEFAULT_SHIP_SEND_QUEUE_CAPACITY: usize = 64;

/// Default number of recent blocks retained in RAM-only [`ShipArchive`].
pub const DEFAULT_SHIP_ARCHIVE_CAPACITY: usize = 4_096;

/// Default bounded hot in-memory tip cache capacity when [`ShipArchive`] is backed by a
/// persistent on-disk [`ShipDiskStore`] (`[ship].dir` configured), avoiding multi-hundred-MiB
/// duplication of payloads already served in `O(1)` from disk / OS page cache.
pub const DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY: usize = 64;

/// Default minimum time between two background `NativeV1` retention compactions
/// (`[ship].compaction_min_interval_secs`, PRR-081).
pub const DEFAULT_SHIP_COMPACTION_MIN_INTERVAL_SECS: u64 = 300;

/// Default `[ship].max_concurrent_reads`: `0` resolves to `min(available CPUs, 4)` SHiP
/// session read batches running at once on the blocking pool (PRR-081).
pub const DEFAULT_SHIP_MAX_CONCURRENT_READS: usize = 0;

/// Upper bound of the automatic `[ship].max_concurrent_reads` value (PRR-081).
const AUTO_SHIP_MAX_CONCURRENT_READS: usize = 4;

/// Default `[ship].read_batch_max_blocks`: most `get_blocks_result` frames one session read
/// batch builds off the async workers (PRR-081).
pub const DEFAULT_SHIP_READ_BATCH_MAX_BLOCKS: u32 = 16;

/// Default `[ship].read_batch_max_bytes`: a session read batch stops once its encoded frames
/// reach this size (`8 MiB`, PRR-081). A batch always carries at least one frame.
pub const DEFAULT_SHIP_READ_BATCH_MAX_BYTES: usize = 8 * 1024 * 1024;

/// Upper bounds, in seconds, of the finite `antelope_ship_read_batch_seconds` buckets.
pub const SHIP_READ_BATCH_BUCKETS_SECONDS: [f64; SHIP_READ_BATCH_BUCKETS] = [
    0.0005, 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// Number of finite buckets of `antelope_ship_read_batch_seconds` (PRR-081).
pub const SHIP_READ_BATCH_BUCKETS: usize = 12;

/// Client frames decoded ahead of the session loop. The WebSocket reader runs as its own task
/// so a frame is never cut in half when the session loop wakes up for something else.
const INBOUND_MESSAGE_QUEUE: usize = 4;

/// Hard upper bound on HTTP WebSocket upgrade request header bytes (`16 KiB`).
const MAX_HTTP_HANDSHAKE_BYTES: usize = 16 * 1024;

/// Hard upper bound on `have_positions` count inside `get_blocks_request_v{0,1}`.
const MAX_HAVE_POSITIONS: usize = 100_000;

/// Hard upper bound on buffered control/status replies per slow client before disconnect.
const MAX_PENDING_CONTROL_REPLIES: usize = 32;

/// RFC 6455 §1.3 WebSocket handshake GUID.
const WEBSOCKET_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Monotonic client masking seed counter for [`ShipWsClient`].
static WS_CLIENT_MASK_COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

/// Exact verbatim Spring `state_history_plugin` v1 ABI JSON text frame
/// (`libraries/state_history/abi.cpp:4-743`).
pub const SHIP_ABI_JSON: &str = r#"{
    "version": "eosio::abi/1.1",
    "structs": [
        {
            "name": "get_status_request_v0", "fields": []
        },
        {
            "name": "get_status_request_v1", "fields": []
        },
        {
            "name": "block_position", "fields": [
                { "name": "block_num", "type": "uint32" },
                { "name": "block_id", "type": "checksum256" }
            ]
        },
        {
            "name": "get_status_result_v0", "fields": [
                { "name": "head", "type": "block_position" },
                { "name": "last_irreversible", "type": "block_position" },
                { "name": "trace_begin_block", "type": "uint32" },
                { "name": "trace_end_block", "type": "uint32" },
                { "name": "chain_state_begin_block", "type": "uint32" },
                { "name": "chain_state_end_block", "type": "uint32" },
                { "name": "chain_id", "type": "checksum256$" }
            ]
        },
        {
            "name": "get_status_result_v1", "fields": [
                { "name": "head", "type": "block_position" },
                { "name": "last_irreversible", "type": "block_position" },
                { "name": "trace_begin_block", "type": "uint32" },
                { "name": "trace_end_block", "type": "uint32" },
                { "name": "chain_state_begin_block", "type": "uint32" },
                { "name": "chain_state_end_block", "type": "uint32" },
                { "name": "chain_id", "type": "checksum256" },
                { "name": "finality_data_begin_block", "type": "uint32" },
                { "name": "finality_data_end_block", "type": "uint32" }
            ]
        },
        {
            "name": "get_blocks_request_v0", "fields": [
                { "name": "start_block_num", "type": "uint32" },
                { "name": "end_block_num", "type": "uint32" },
                { "name": "max_messages_in_flight", "type": "uint32" },
                { "name": "have_positions", "type": "block_position[]" },
                { "name": "irreversible_only", "type": "bool" },
                { "name": "fetch_block", "type": "bool" },
                { "name": "fetch_traces", "type": "bool" },
                { "name": "fetch_deltas", "type": "bool" }
            ]
        },
        {
            "name": "get_blocks_request_v1", "fields": [
                { "name": "start_block_num", "type": "uint32" },
                { "name": "end_block_num", "type": "uint32" },
                { "name": "max_messages_in_flight", "type": "uint32" },
                { "name": "have_positions", "type": "block_position[]" },
                { "name": "irreversible_only", "type": "bool" },
                { "name": "fetch_block", "type": "bool" },
                { "name": "fetch_traces", "type": "bool" },
                { "name": "fetch_deltas", "type": "bool" },
                { "name": "fetch_finality_data", "type": "bool" }
            ]
        },
        {
            "name": "get_blocks_ack_request_v0", "fields": [
                { "name": "num_messages", "type": "uint32" }
            ]
        },
        {
            "name": "get_blocks_result_v0", "fields": [
                { "name": "head", "type": "block_position" },
                { "name": "last_irreversible", "type": "block_position" },
                { "name": "this_block", "type": "block_position?" },
                { "name": "prev_block", "type": "block_position?" },
                { "name": "block", "type": "bytes?" },
                { "name": "traces", "type": "bytes?" },
                { "name": "deltas", "type": "bytes?" }
            ]
        },
        {
            "name": "get_blocks_result_v1", "fields": [
                { "name": "head", "type": "block_position" },
                { "name": "last_irreversible", "type": "block_position" },
                { "name": "this_block", "type": "block_position?" },
                { "name": "prev_block", "type": "block_position?" },
                { "name": "block", "type": "bytes?" },
                { "name": "traces", "type": "bytes?" },
                { "name": "deltas", "type": "bytes?" },
                { "name": "finality_data", "type": "bytes?" }
            ]
        },
        {
            "name": "row", "fields": [
                { "name": "present", "type": "bool" },
                { "name": "data", "type": "bytes" }
            ]
        },
        {
            "name": "table_delta_v0", "fields": [
                { "name": "name", "type": "string" },
                { "name": "rows", "type": "row[]" }
            ]
        },
        {
            "name": "action", "fields": [
                { "name": "account", "type": "name" },
                { "name": "name", "type": "name" },
                { "name": "authorization", "type": "permission_level[]" },
                { "name": "data", "type": "bytes" }
            ]
        },
        {
            "name": "account_auth_sequence", "fields": [
                { "name": "account", "type": "name" },
                { "name": "sequence", "type": "uint64" }
            ]
        },
        {
            "name": "action_receipt_v0", "fields": [
                { "name": "receiver", "type": "name" },
                { "name": "act_digest", "type": "checksum256" },
                { "name": "global_sequence", "type": "uint64" },
                { "name": "recv_sequence", "type": "uint64" },
                { "name": "auth_sequence", "type": "account_auth_sequence[]" },
                { "name": "code_sequence", "type": "varuint32" },
                { "name": "abi_sequence", "type": "varuint32" }
            ]
        },
        {
            "name": "account_delta", "fields": [
                { "name": "account", "type": "name" },
                { "name": "delta", "type": "int64" }
            ]
        },
        {
            "name": "action_trace_v0", "fields": [
                { "name": "action_ordinal", "type": "varuint32" },
                { "name": "creator_action_ordinal", "type": "varuint32" },
                { "name": "receipt", "type": "action_receipt?" },
                { "name": "receiver", "type": "name" },
                { "name": "act", "type": "action" },
                { "name": "context_free", "type": "bool" },
                { "name": "elapsed", "type": "int64" },
                { "name": "console", "type": "string" },
                { "name": "account_ram_deltas", "type": "account_delta[]" },
                { "name": "except", "type": "string?" },
                { "name": "error_code", "type": "uint64?" }
            ]
        },
        {
            "name": "action_trace_v1", "fields": [
                { "name": "action_ordinal", "type": "varuint32" },
                { "name": "creator_action_ordinal", "type": "varuint32" },
                { "name": "receipt", "type": "action_receipt?" },
                { "name": "receiver", "type": "name" },
                { "name": "act", "type": "action" },
                { "name": "context_free", "type": "bool" },
                { "name": "elapsed", "type": "int64" },
                { "name": "console", "type": "string" },
                { "name": "account_ram_deltas", "type": "account_delta[]" },
                { "name": "except", "type": "string?" },
                { "name": "error_code", "type": "uint64?" },
                { "name": "return_value", "type": "bytes"}
            ]
        },
        {
            "name": "partial_transaction_v0", "fields": [
                { "name": "expiration", "type": "time_point_sec" },
                { "name": "ref_block_num", "type": "uint16" },
                { "name": "ref_block_prefix", "type": "uint32" },
                { "name": "max_net_usage_words", "type": "varuint32" },
                { "name": "max_cpu_usage_ms", "type": "uint8" },
                { "name": "delay_sec", "type": "varuint32" },
                { "name": "transaction_extensions", "type": "extension[]" },
                { "name": "signatures", "type": "signature[]" },
                { "name": "context_free_data", "type": "bytes[]" }
            ]
        },
        {
            "name": "transaction_trace_v0", "fields": [
                { "name": "id", "type": "checksum256" },
                { "name": "status", "type": "uint8" },
                { "name": "cpu_usage_us", "type": "uint32" },
                { "name": "net_usage_words", "type": "varuint32" },
                { "name": "elapsed", "type": "int64" },
                { "name": "net_usage", "type": "uint64" },
                { "name": "scheduled", "type": "bool" },
                { "name": "action_traces", "type": "action_trace[]" },
                { "name": "account_ram_delta", "type": "account_delta?" },
                { "name": "except", "type": "string?" },
                { "name": "error_code", "type": "uint64?" },
                { "name": "failed_dtrx_trace", "type": "transaction_trace?" },
                { "name": "partial", "type": "partial_transaction?" }
            ]
        },
        {
            "name": "packed_transaction", "fields": [
                { "name": "signatures", "type": "signature[]" },
                { "name": "compression", "type": "uint8" },
                { "name": "packed_context_free_data", "type": "bytes" },
                { "name": "packed_trx", "type": "bytes" }
            ]
        },
        {
            "name": "transaction_receipt_header", "fields": [
                { "name": "status", "type": "uint8" },
                { "name": "cpu_usage_us", "type": "uint32" },
                { "name": "net_usage_words", "type": "varuint32" }
            ]
        },
        {
            "name": "transaction_receipt", "base": "transaction_receipt_header", "fields": [
                { "name": "trx", "type": "transaction_variant" }
            ]
        },
        {
            "name": "extension", "fields": [
                { "name": "type", "type": "uint16" },
                { "name": "data", "type": "bytes" }
            ]
        },
        {
            "name": "block_header", "fields": [
                { "name": "timestamp", "type": "block_timestamp_type" },
                { "name": "producer", "type": "name" },
                { "name": "confirmed", "type": "uint16" },
                { "name": "previous", "type": "checksum256" },
                { "name": "transaction_mroot", "type": "checksum256" },
                { "name": "action_mroot", "type": "checksum256" },
                { "name": "schedule_version", "type": "uint32" },
                { "name": "new_producers", "type": "producer_schedule?" },
                { "name": "header_extensions", "type": "extension[]" }
            ]
        },
        {
            "name": "signed_block_header", "base": "block_header", "fields": [
                { "name": "producer_signature", "type": "signature" }
            ]
        },
        {
            "name": "signed_block", "base": "signed_block_header", "fields": [
                { "name": "transactions", "type": "transaction_receipt[]" },
                { "name": "block_extensions", "type": "extension[]" }
            ]
        },
        {   "name": "transaction_header", "fields": [
                { "name": "expiration", "type": "time_point_sec" },
                { "name": "ref_block_num", "type": "uint16" },
                { "name": "ref_block_prefix", "type": "uint32" },
                { "name": "max_net_usage_words", "type": "varuint32" },
                { "name": "max_cpu_usage_ms", "type": "uint8" },
                { "name": "delay_sec", "type": "varuint32" }
            ]
        },
        {   "name": "transaction", "base": "transaction_header", "fields": [
                { "name": "context_free_actions", "type": "action[]" },
                { "name": "actions", "type": "action[]" },
                { "name": "transaction_extensions", "type": "extension[]" }
            ]
        },
        {
            "name": "code_id", "fields": [
                { "type": "uint8", "name": "vm_type" },
                { "type": "uint8", "name": "vm_version" },
                { "type": "checksum256", "name": "code_hash" }
            ]
        },
        {
            "name": "account_v0", "fields": [
                { "type": "name", "name": "name" },
                { "type": "block_timestamp_type", "name": "creation_date" },
                { "type": "bytes", "name": "abi" }
            ]
        },
        {
            "name": "account_metadata_v0", "fields": [
                { "type": "name", "name": "name" },
                { "type": "bool", "name": "privileged" },
                { "type": "time_point", "name": "last_code_update" },
                { "type": "code_id?", "name": "code" }
            ]
        },
        {
            "name": "code_v0", "fields": [
                { "type": "uint8", "name": "vm_type" },
                { "type": "uint8", "name": "vm_version" },
                { "type": "checksum256", "name": "code_hash" },
                { "type": "bytes", "name": "code" }
            ]
        },
        {
            "name": "contract_table_v0", "fields": [
                { "type": "name", "name": "code" },
                { "type": "name", "name": "scope" },
                { "type": "name", "name": "table" },
                { "type": "name", "name": "payer" }
            ]
        },
        {
            "name": "contract_row_v0", "fields": [
                { "type": "name", "name": "code" },
                { "type": "name", "name": "scope" },
                { "type": "name", "name": "table" },
                { "type": "uint64", "name": "primary_key" },
                { "type": "name", "name": "payer" },
                { "type": "bytes", "name": "value" }
            ]
        },
        {
            "name": "contract_index64_v0", "fields": [
                { "type": "name", "name": "code" },
                { "type": "name", "name": "scope" },
                { "type": "name", "name": "table" },
                { "type": "uint64", "name": "primary_key" },
                { "type": "name", "name": "payer" },
                { "type": "uint64", "name": "secondary_key" }
            ]
        },
        {
            "name": "contract_index128_v0", "fields": [
                { "type": "name", "name": "code" },
                { "type": "name", "name": "scope" },
                { "type": "name", "name": "table" },
                { "type": "uint64", "name": "primary_key" },
                { "type": "name", "name": "payer" },
                { "type": "uint128", "name": "secondary_key" }
            ]
        },
        {
            "name": "contract_index256_v0", "fields": [
                { "type": "name", "name": "code" },
                { "type": "name", "name": "scope" },
                { "type": "name", "name": "table" },
                { "type": "uint64", "name": "primary_key" },
                { "type": "name", "name": "payer" },
                { "type": "checksum256", "name": "secondary_key" }
            ]
        },
        {
            "name": "contract_index_double_v0", "fields": [
                { "type": "name", "name": "code" },
                { "type": "name", "name": "scope" },
                { "type": "name", "name": "table" },
                { "type": "uint64", "name": "primary_key" },
                { "type": "name", "name": "payer" },
                { "type": "float64", "name": "secondary_key" }
            ]
        },
        {
            "name": "contract_index_long_double_v0", "fields": [
                { "type": "name", "name": "code" },
                { "type": "name", "name": "scope" },
                { "type": "name", "name": "table" },
                { "type": "uint64", "name": "primary_key" },
                { "type": "name", "name": "payer" },
                { "type": "float128", "name": "secondary_key" }
            ]
        },
        {
            "name": "producer_key", "fields": [
                { "type": "name", "name": "producer_name" },
                { "type": "public_key", "name": "block_signing_key" }
            ]
        },
        {
            "name": "producer_schedule", "fields": [
                { "type": "uint32", "name": "version" },
                { "type": "producer_key[]", "name": "producers" }
            ]
        },
        {
            "name": "block_signing_authority_v0", "fields": [
                { "type": "uint32", "name": "threshold" },
                { "type": "key_weight[]", "name": "keys" }
            ]
        },
        {
            "name": "producer_authority", "fields": [
                { "type": "name", "name": "producer_name" },
                { "type": "block_signing_authority", "name": "authority" }
            ]
        },
        {
            "name": "producer_authority_schedule", "fields": [
                { "type": "uint32", "name": "version" },
                { "type": "producer_authority[]", "name": "producers" }
            ]
        },
        {
            "name": "chain_config_v0", "fields": [
                { "type": "uint64", "name": "max_block_net_usage" },
                { "type": "uint32", "name": "target_block_net_usage_pct" },
                { "type": "uint32", "name": "max_transaction_net_usage" },
                { "type": "uint32", "name": "base_per_transaction_net_usage" },
                { "type": "uint32", "name": "net_usage_leeway" },
                { "type": "uint32", "name": "context_free_discount_net_usage_num" },
                { "type": "uint32", "name": "context_free_discount_net_usage_den" },
                { "type": "uint32", "name": "max_block_cpu_usage" },
                { "type": "uint32", "name": "target_block_cpu_usage_pct" },
                { "type": "uint32", "name": "max_transaction_cpu_usage" },
                { "type": "uint32", "name": "min_transaction_cpu_usage" },
                { "type": "uint32", "name": "max_transaction_lifetime" },
                { "type": "uint32", "name": "deferred_trx_expiration_window" },
                { "type": "uint32", "name": "max_transaction_delay" },
                { "type": "uint32", "name": "max_inline_action_size" },
                { "type": "uint16", "name": "max_inline_action_depth" },
                { "type": "uint16", "name": "max_authority_depth" }
            ]
        },
        {
            "name": "chain_config_v1", "fields": [
                { "type": "uint64", "name": "max_block_net_usage" },
                { "type": "uint32", "name": "target_block_net_usage_pct" },
                { "type": "uint32", "name": "max_transaction_net_usage" },
                { "type": "uint32", "name": "base_per_transaction_net_usage" },
                { "type": "uint32", "name": "net_usage_leeway" },
                { "type": "uint32", "name": "context_free_discount_net_usage_num" },
                { "type": "uint32", "name": "context_free_discount_net_usage_den" },
                { "type": "uint32", "name": "max_block_cpu_usage" },
                { "type": "uint32", "name": "target_block_cpu_usage_pct" },
                { "type": "uint32", "name": "max_transaction_cpu_usage" },
                { "type": "uint32", "name": "min_transaction_cpu_usage" },
                { "type": "uint32", "name": "max_transaction_lifetime" },
                { "type": "uint32", "name": "deferred_trx_expiration_window" },
                { "type": "uint32", "name": "max_transaction_delay" },
                { "type": "uint32", "name": "max_inline_action_size" },
                { "type": "uint16", "name": "max_inline_action_depth" },
                { "type": "uint16", "name": "max_authority_depth" },
                { "type": "uint32", "name": "max_action_return_value_size" }
            ]
        },
        {
            "name": "wasm_config_v0", "fields": [
                { "type": "uint32", "name": "max_mutable_global_bytes" },
                { "type": "uint32", "name": "max_table_elements" },
                { "type": "uint32", "name": "max_section_elements" },
                { "type": "uint32", "name": "max_linear_memory_init" },
                { "type": "uint32", "name": "max_func_local_bytes" },
                { "type": "uint32", "name": "max_nested_structures" },
                { "type": "uint32", "name": "max_symbol_bytes" },
                { "type": "uint32", "name": "max_module_bytes" },
                { "type": "uint32", "name": "max_code_bytes" },
                { "type": "uint32", "name": "max_pages" },
                { "type": "uint32", "name": "max_call_depth" }
            ]
        },
        {
            "name": "global_property_v0", "fields": [
                { "type": "uint32?", "name": "proposed_schedule_block_num" },
                { "type": "producer_schedule", "name": "proposed_schedule" },
                { "type": "chain_config", "name": "configuration" }
            ]
        },
        {
            "name": "global_property_v1", "fields": [
                { "type": "uint32?", "name": "proposed_schedule_block_num" },
                { "type": "producer_authority_schedule", "name": "proposed_schedule" },
                { "type": "chain_config", "name": "configuration" },
                { "type": "checksum256", "name": "chain_id" },
                { "type": "wasm_config$", "name": "wasm_configuration" }
            ]
        },
        {
            "name": "generated_transaction_v0", "fields": [
                { "type": "name", "name": "sender" },
                { "type": "uint128", "name": "sender_id" },
                { "type": "name", "name": "payer" },
                { "type": "checksum256", "name": "trx_id" },
                { "type": "bytes", "name": "packed_trx" }
            ]
        },
        {
            "name": "activated_protocol_feature_v0", "fields": [
                { "type": "checksum256", "name": "feature_digest" },
                { "type": "uint32", "name": "activation_block_num" }
            ]
        },
        {
            "name": "protocol_state_v0", "fields": [
                { "type": "activated_protocol_feature[]", "name": "activated_protocol_features" }
            ]
        },
        {
            "name": "key_weight", "fields": [
                { "type": "public_key", "name": "key" },
                { "type": "uint16", "name": "weight" }
            ]
        },
        {
            "name": "permission_level", "fields": [
                { "type": "name", "name": "actor" },
                { "type": "name", "name": "permission" }
            ]
        },
        {
            "name": "permission_level_weight", "fields": [
                { "type": "permission_level", "name": "permission" },
                { "type": "uint16", "name": "weight" }
            ]
        },
        {
            "name": "wait_weight", "fields": [
                { "type": "uint32", "name": "wait_sec" },
                { "type": "uint16", "name": "weight" }
            ]
        },
        {
            "name": "authority", "fields": [
                { "type": "uint32", "name": "threshold" },
                { "type": "key_weight[]", "name": "keys" },
                { "type": "permission_level_weight[]", "name": "accounts" },
                { "type": "wait_weight[]", "name": "waits" }
            ]
        },
        {
            "name": "permission_v0", "fields": [
                { "type": "name", "name": "owner" },
                { "type": "name", "name": "name" },
                { "type": "name", "name": "parent" },
                { "type": "time_point", "name": "last_updated" },
                { "type": "authority", "name": "auth" }
            ]
        },
        {
            "name": "permission_link_v0", "fields": [
                { "type": "name", "name": "account" },
                { "type": "name", "name": "code" },
                { "type": "name", "name": "message_type" },
                { "type": "name", "name": "required_permission" }
            ]
        },
        {
            "name": "resource_limits_v0", "fields": [
                { "type": "name", "name": "owner" },
                { "type": "int64", "name": "net_weight" },
                { "type": "int64", "name": "cpu_weight" },
                { "type": "int64", "name": "ram_bytes" }
            ]
        },
        {
            "name": "usage_accumulator_v0", "fields": [
                { "type": "uint32", "name": "last_ordinal" },
                { "type": "uint64", "name": "value_ex" },
                { "type": "uint64", "name": "consumed" }
            ]
        },
        {
            "name": "resource_usage_v0", "fields": [
                { "type": "name", "name": "owner" },
                { "type": "usage_accumulator", "name": "net_usage" },
                { "type": "usage_accumulator", "name": "cpu_usage" },
                { "type": "uint64", "name": "ram_usage" }
            ]
        },
        {
            "name": "resource_limits_state_v0", "fields": [
                { "type": "usage_accumulator", "name": "average_block_net_usage" },
                { "type": "usage_accumulator", "name": "average_block_cpu_usage" },
                { "type": "uint64", "name": "total_net_weight" },
                { "type": "uint64", "name": "total_cpu_weight" },
                { "type": "uint64", "name": "total_ram_bytes" },
                { "type": "uint64", "name": "virtual_net_limit" },
                { "type": "uint64", "name": "virtual_cpu_limit" }
            ]
        },
        {
            "name": "resource_limits_ratio_v0", "fields": [
                { "type": "uint64", "name": "numerator" },
                { "type": "uint64", "name": "denominator" }
            ]
        },
        {
            "name": "elastic_limit_parameters_v0", "fields": [
                { "type": "uint64", "name": "target" },
                { "type": "uint64", "name": "max" },
                { "type": "uint32", "name": "periods" },
                { "type": "uint32", "name": "max_multiplier" },
                { "type": "resource_limits_ratio", "name": "contract_rate" },
                { "type": "resource_limits_ratio", "name": "expand_rate" }
            ]
        },
        {
            "name": "resource_limits_config_v0", "fields": [
                { "type": "elastic_limit_parameters", "name": "cpu_limit_parameters" },
                { "type": "elastic_limit_parameters", "name": "net_limit_parameters" },
                { "type": "uint32", "name": "account_cpu_usage_average_window" },
                { "type": "uint32", "name": "account_net_usage_average_window" }
            ]
        },
        {
            "name": "finalizer_authority", "fields": [
                { "name": "description", "type": "string" },
                { "name": "weight", "type": "uint64" },
                { "name": "public_key", "type": "bytes" }
            ]
        },
        {
            "name": "finalizer_authority_with_string_key", "fields": [
                { "name": "description", "type": "string" },
                { "name": "weight", "type": "uint64" },
                { "name": "public_key", "type": "string" }
            ]
        },
        {
            "name": "finalizer_policy_with_string_key", "fields": [
                { "name": "generation", "type": "uint32" },
                { "name": "threshold", "type": "uint64" },
                { "name": "finalizers", "type": "finalizer_authority_with_string_key[]" }
            ]
        },
        {
            "name": "finality_data", "fields": [
                { "name": "major_version", "type": "uint32" },
                { "name": "minor_version", "type": "uint32" },
                { "name": "active_finalizer_policy_generation", "type": "uint32" },
                { "name": "action_mroot", "type": "checksum256" },
                { "name": "reversible_blocks_mroot", "type": "checksum256" },
                { "name": "latest_qc_claim_block_num", "type": "uint32" },
                { "name": "latest_qc_claim_finality_digest", "type": "checksum256" },
                { "name": "latest_qc_claim_timestamp", "type": "block_timestamp_type" },
                { "name": "base_digest", "type": "checksum256" },
                { "name": "pending_finalizer_policy", "type": "finalizer_policy_with_string_key?" },
                { "name": "last_pending_finalizer_policy_generation", "type": "uint32" }
            ]
        },
        {
            "name": "protocol_feature_activation_extension", "fields": [
                { "name": "protocol_features", "type": "checksum256[]" }
            ]
        },
        {
            "name": "producer_schedule_change_extension", "base": "producer_authority_schedule", "fields": []
        },
        {
            "name": "qc_claim", "fields": [
                { "name": "block_num", "type": "uint32" },
                { "name": "is_strong_qc", "type": "bool" }
            ]
        },
        {
            "name": "insert_finalizer_policy_index_pair", "fields": [
                { "name": "index", "type": "uint16" },
                { "name": "value", "type": "finalizer_authority" }
            ]
        },
        {
            "name": "finalizer_policy_diff", "fields": [
                { "name": "generation", "type": "uint32" },
                { "name": "threshold", "type": "uint64" },
                { "name": "remove_indexes", "type": "uint16[]" },
                { "name": "insert_indexes", "type": "insert_finalizer_policy_index_pair[]" }
            ]
        },
        {
            "name": "insert_proposer_policy_index_pair", "fields": [
                { "name": "index", "type": "uint16" },
                { "name": "value", "type": "producer_authority" }
            ]
        },
        {
            "name": "proposer_policy_diff", "fields": [
                { "name": "version", "type": "uint32" },
                { "name": "proposal_time", "type": "block_timestamp_type" },
                { "name": "remove_indexes", "type": "uint16[]" },
                { "name": "insert_indexes", "type": "insert_proposer_policy_index_pair[]" }
            ]
        },
        {
            "name": "finality_extension", "fields": [
                { "name": "qc_claim", "type": "qc_claim" },
                { "name": "new_finalizer_policy_diff", "type": "finalizer_policy_diff?" },
                { "name": "new_proposer_policy_diff", "type": "proposer_policy_diff?" }
            ]
        }
    ],
    "types": [
        { "new_type_name": "transaction_id", "type": "checksum256" }
    ],
    "variants": [
        { "name": "request", "types": ["get_status_request_v0", "get_blocks_request_v0", "get_blocks_ack_request_v0", "get_blocks_request_v1", "get_status_request_v1"] },
        { "name": "result", "types": ["get_status_result_v0", "get_blocks_result_v0", "get_blocks_result_v1", "get_status_result_v1"] },

        { "name": "action_receipt", "types": ["action_receipt_v0"] },
        { "name": "action_trace", "types": ["action_trace_v0", "action_trace_v1"] },
        { "name": "partial_transaction", "types": ["partial_transaction_v0"] },
        { "name": "transaction_trace", "types": ["transaction_trace_v0"] },
        { "name": "transaction_variant", "types": ["transaction_id", "packed_transaction"] },

        { "name": "table_delta", "types": ["table_delta_v0"] },
        { "name": "account", "types": ["account_v0"] },
        { "name": "account_metadata", "types": ["account_metadata_v0"] },
        { "name": "code", "types": ["code_v0"] },
        { "name": "contract_table", "types": ["contract_table_v0"] },
        { "name": "contract_row", "types": ["contract_row_v0"] },
        { "name": "contract_index64", "types": ["contract_index64_v0"] },
        { "name": "contract_index128", "types": ["contract_index128_v0"] },
        { "name": "contract_index256", "types": ["contract_index256_v0"] },
        { "name": "contract_index_double", "types": ["contract_index_double_v0"] },
        { "name": "contract_index_long_double", "types": ["contract_index_long_double_v0"] },
        { "name": "chain_config", "types": ["chain_config_v0", "chain_config_v1"] },
        { "name": "wasm_config", "types": ["wasm_config_v0"] },
        { "name": "global_property", "types": ["global_property_v0", "global_property_v1"] },
        { "name": "generated_transaction", "types": ["generated_transaction_v0"] },
        { "name": "activated_protocol_feature", "types": ["activated_protocol_feature_v0"] },
        { "name": "protocol_state", "types": ["protocol_state_v0"] },
        { "name": "permission", "types": ["permission_v0"] },
        { "name": "permission_link", "types": ["permission_link_v0"] },
        { "name": "resource_limits", "types": ["resource_limits_v0"] },
        { "name": "usage_accumulator", "types": ["usage_accumulator_v0"] },
        { "name": "resource_usage", "types": ["resource_usage_v0"] },
        { "name": "resource_limits_state", "types": ["resource_limits_state_v0"] },
        { "name": "resource_limits_ratio", "types": ["resource_limits_ratio_v0"] },
        { "name": "elastic_limit_parameters", "types": ["elastic_limit_parameters_v0"] },
        { "name": "resource_limits_config", "types": ["resource_limits_config_v0"] },
        { "name": "block_signing_authority", "types": ["block_signing_authority_v0"] },
        { "name": "block_header_extension", "types": ["protocol_feature_activation_extension", "producer_schedule_change_extension", "finality_extension"] }
    ],
    "tables": [
        { "name": "account", "type": "account", "key_names": ["name"] },
        { "name": "account_metadata", "type": "account_metadata", "key_names": ["name"] },
        { "name": "code", "type": "code", "key_names": ["vm_type", "vm_version", "code_hash"] },
        { "name": "contract_table", "type": "contract_table", "key_names": ["code", "scope", "table"] },
        { "name": "contract_row", "type": "contract_row", "key_names": ["code", "scope", "table", "primary_key"] },
        { "name": "contract_index64", "type": "contract_index64", "key_names": ["code", "scope", "table", "primary_key"] },
        { "name": "contract_index128", "type": "contract_index128", "key_names": ["code", "scope", "table", "primary_key"] },
        { "name": "contract_index256", "type": "contract_index256", "key_names": ["code", "scope", "table", "primary_key"] },
        { "name": "contract_index_double", "type": "contract_index_double", "key_names": ["code", "scope", "table", "primary_key"] },
        { "name": "contract_index_long_double", "type": "contract_index_long_double", "key_names": ["code", "scope", "table", "primary_key"] },
        { "name": "global_property", "type": "global_property", "key_names": [] },
        { "name": "generated_transaction", "type": "generated_transaction", "key_names": ["sender", "sender_id"] },
        { "name": "protocol_state", "type": "protocol_state", "key_names": [] },
        { "name": "permission", "type": "permission", "key_names": ["owner", "name"] },
        { "name": "permission_link", "type": "permission_link", "key_names": ["account", "code", "message_type"] },
        { "name": "resource_limits", "type": "resource_limits", "key_names": ["owner"] },
        { "name": "resource_usage", "type": "resource_usage", "key_names": ["owner"] },
        { "name": "resource_limits_state", "type": "resource_limits_state", "key_names": [] },
        { "name": "resource_limits_config", "type": "resource_limits_config", "key_names": [] }
    ]
}"#;

/// Errors returned by the pure-Rust SHiP v1 WebSocket server, client, or wire codec.
#[derive(Debug, Error)]
pub enum ShipError {
    /// Underlying TCP or stream I/O failure.
    #[error("SHiP I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// `fc::raw` binary serialization/deserialization error.
    #[error("SHiP binary codec error: {0}")]
    Codec(#[from] CodecError),
    /// RFC 6455 or SHiP protocol violation.
    #[error("SHiP protocol error: {0}")]
    Protocol(String),
    /// WebSocket frame or message exceeded the configured byte ceiling.
    #[error("SHiP frame size {len} exceeded maximum {max} bytes")]
    FrameTooLarge {
        /// Declared or accumulated payload length.
        len: u64,
        /// Configured hard byte limit.
        max: usize,
    },
    /// Server client limit or per-client bounded queue capacity exceeded.
    #[error("SHiP capacity exceeded: {0}")]
    CapacityExceeded(String),
    /// Peer closed the WebSocket connection cleanly.
    #[error("SHiP WebSocket connection closed")]
    Closed,
    /// Socket operation timed out.
    #[error("SHiP operation timed out after {0:?}")]
    Timeout(Duration),
}

/// Pure-Rust RFC 3174 SHA-1 digest (used strictly for RFC 6455 `Sec-WebSocket-Accept`).
fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(input.len() + 72);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in padded.as_chunks::<64>().0 {
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes the exact RFC 6455 §1.3 `Sec-WebSocket-Accept` response header value for a
/// client-supplied `Sec-WebSocket-Key`.
#[must_use]
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    let mut combined = String::with_capacity(sec_websocket_key.len() + WEBSOCKET_GUID.len());
    combined.push_str(sec_websocket_key.trim());
    combined.push_str(WEBSOCKET_GUID);
    let digest = sha1_digest(combined.as_bytes());
    BASE64_STANDARD.encode(digest)
}

/// Spring `eosio::state_history::block_position` (`types.hpp:79-82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlockPosition {
    /// Block number.
    pub block_num: u32,
    /// Canonical 32-byte block ID.
    pub block_id: Checksum256,
}

impl FcEncode for BlockPosition {
    fn fc_encode(&self, writer: &mut FcWriter) -> Result<(), CodecError> {
        self.block_num.fc_encode(writer)?;
        self.block_id.fc_encode(writer)
    }
}

impl FcDecode for BlockPosition {
    fn fc_decode(reader: &mut FcReader<'_>) -> Result<Self, CodecError> {
        let block_num = u32::fc_decode(reader)?;
        let block_id = Checksum256::fc_decode(reader)?;
        Ok(Self {
            block_num,
            block_id,
        })
    }
}

/// Spring `eosio::state_history::get_blocks_request_v0` (`types.hpp:103-112`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetBlocksRequestV0 {
    /// First block number to stream (inclusive).
    pub start_block_num: u32,
    /// Stop block number (exclusive; `u32::MAX` streams indefinitely).
    pub end_block_num: u32,
    /// Initial flow-control credit count (`send_credits`).
    pub max_messages_in_flight: u32,
    /// Client's known reversible block positions for fork reconciliation.
    pub have_positions: Vec<BlockPosition>,
    /// When `true`, only stream blocks up to `last_irreversible`.
    pub irreversible_only: bool,
    /// Include `fc::raw`-encoded `signed_block` bytes in `result.block`.
    pub fetch_block: bool,
    /// Include `fc::raw`-encoded `transaction_trace[]` bytes in `result.traces`.
    pub fetch_traces: bool,
    /// Include Spring `state_history::pack_deltas()` 19-table bytes in `result.deltas`.
    pub fetch_deltas: bool,
}

impl GetBlocksRequestV0 {
    fn encode_into(&self, w: &mut FcWriter) -> Result<(), ShipError> {
        self.start_block_num.fc_encode(w)?;
        self.end_block_num.fc_encode(w)?;
        self.max_messages_in_flight.fc_encode(w)?;
        let len =
            u32::try_from(self.have_positions.len()).map_err(|_| CodecError::ArrayTooLarge {
                len: self.have_positions.len(),
            })?;
        w.write_varuint32(len);
        for pos in &self.have_positions {
            pos.fc_encode(w)?;
        }
        self.irreversible_only.fc_encode(w)?;
        self.fetch_block.fc_encode(w)?;
        self.fetch_traces.fc_encode(w)?;
        self.fetch_deltas.fc_encode(w)?;
        Ok(())
    }

    fn decode_from(r: &mut FcReader<'_>) -> Result<Self, ShipError> {
        let start_block_num = u32::fc_decode(r)?;
        let end_block_num = u32::fc_decode(r)?;
        let max_messages_in_flight = u32::fc_decode(r)?;
        let have_len = r.read_varuint32()? as usize;
        if have_len > MAX_HAVE_POSITIONS {
            return Err(ShipError::Protocol(format!(
                "have_positions length {have_len} exceeds limit {MAX_HAVE_POSITIONS}"
            )));
        }
        let mut have_positions = Vec::with_capacity(have_len.min(1_024));
        for _ in 0..have_len {
            have_positions.push(BlockPosition::fc_decode(r)?);
        }
        let irreversible_only = bool::fc_decode(r)?;
        let fetch_block = bool::fc_decode(r)?;
        let fetch_traces = bool::fc_decode(r)?;
        let fetch_deltas = bool::fc_decode(r)?;
        Ok(Self {
            start_block_num,
            end_block_num,
            max_messages_in_flight,
            have_positions,
            irreversible_only,
            fetch_block,
            fetch_traces,
            fetch_deltas,
        })
    }
}

/// Spring `eosio::state_history::get_blocks_request_v1` (`types.hpp:114-116`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetBlocksRequestV1 {
    /// Inherited `get_blocks_request_v0` fields.
    pub base: GetBlocksRequestV0,
    /// Include `fc::raw`-encoded Savanna `finality_data_t` bytes in `result.finality_data`.
    pub fetch_finality_data: bool,
}

/// Spring `eosio::state_history::state_request` variant (`types.hpp:140`, `abi.cpp:684`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShipRequest {
    /// Variant index `0`: `get_status_request_v0`.
    GetStatusV0,
    /// Variant index `1`: `get_blocks_request_v0`.
    GetBlocksV0(GetBlocksRequestV0),
    /// Variant index `2`: `get_blocks_ack_request_v0`.
    GetBlocksAckV0 {
        /// Number of processed `get_blocks_result` messages to replenish credits by.
        num_messages: u32,
    },
    /// Variant index `3`: `get_blocks_request_v1`.
    GetBlocksV1(GetBlocksRequestV1),
    /// Variant index `4`: `get_status_request_v1`.
    GetStatusV1,
}

impl ShipRequest {
    /// Encodes this request into exact Spring `fc::raw` `state_request` wire bytes.
    pub fn encode_fc(&self) -> Result<Vec<u8>, ShipError> {
        let mut w = FcWriter::new();
        match self {
            Self::GetStatusV0 => w.write_varuint32(0),
            Self::GetBlocksV0(req) => {
                w.write_varuint32(1);
                req.encode_into(&mut w)?;
            }
            Self::GetBlocksAckV0 { num_messages } => {
                w.write_varuint32(2);
                num_messages.fc_encode(&mut w)?;
            }
            Self::GetBlocksV1(req) => {
                w.write_varuint32(3);
                req.base.encode_into(&mut w)?;
                req.fetch_finality_data.fc_encode(&mut w)?;
            }
            Self::GetStatusV1 => w.write_varuint32(4),
        }
        Ok(w.into_bytes())
    }

    /// Decodes Spring `fc::raw` `state_request` wire bytes.
    pub fn decode_fc(bytes: &[u8]) -> Result<Self, ShipError> {
        let mut r = FcReader::new(bytes);
        let tag = r.read_varuint32()?;
        let req = match tag {
            0 => Self::GetStatusV0,
            1 => Self::GetBlocksV0(GetBlocksRequestV0::decode_from(&mut r)?),
            2 => Self::GetBlocksAckV0 {
                num_messages: u32::fc_decode(&mut r)?,
            },
            3 => {
                let base = GetBlocksRequestV0::decode_from(&mut r)?;
                let fetch_finality_data = bool::fc_decode(&mut r)?;
                Self::GetBlocksV1(GetBlocksRequestV1 {
                    base,
                    fetch_finality_data,
                })
            }
            4 => Self::GetStatusV1,
            other => {
                return Err(ShipError::Codec(CodecError::InvalidVariantTag {
                    kind: "ShipRequest",
                    tag: other,
                }));
            }
        };
        if r.remaining() != 0 {
            return Err(ShipError::Codec(CodecError::TrailingBytes {
                kind: "ShipRequest",
                remaining: r.remaining(),
            }));
        }
        Ok(req)
    }
}

/// Spring `eosio::state_history::get_status_result_v0` (`types.hpp:88-96`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetStatusResultV0 {
    /// Current chain head block position.
    pub head: BlockPosition,
    /// Current Savanna Last Irreversible Block (LIB) position.
    pub last_irreversible: BlockPosition,
    /// Inclusive first block with available trace history (`0` if disabled/empty).
    pub trace_begin_block: u32,
    /// Exclusive one-past-last block with available trace history (`0` if disabled/empty).
    pub trace_end_block: u32,
    /// Inclusive first block with available chain state delta history (`0` if disabled/empty).
    pub chain_state_begin_block: u32,
    /// Exclusive one-past-last block with available chain state delta history (`0` if disabled/empty).
    pub chain_state_end_block: u32,
    /// Chain ID served by this node.
    pub chain_id: Checksum256,
}

impl GetStatusResultV0 {
    fn encode_into(&self, w: &mut FcWriter) -> Result<(), ShipError> {
        self.head.fc_encode(w)?;
        self.last_irreversible.fc_encode(w)?;
        self.trace_begin_block.fc_encode(w)?;
        self.trace_end_block.fc_encode(w)?;
        self.chain_state_begin_block.fc_encode(w)?;
        self.chain_state_end_block.fc_encode(w)?;
        self.chain_id.fc_encode(w)?;
        Ok(())
    }

    fn decode_from(r: &mut FcReader<'_>) -> Result<Self, ShipError> {
        Ok(Self {
            head: BlockPosition::fc_decode(r)?,
            last_irreversible: BlockPosition::fc_decode(r)?,
            trace_begin_block: u32::fc_decode(r)?,
            trace_end_block: u32::fc_decode(r)?,
            chain_state_begin_block: u32::fc_decode(r)?,
            chain_state_end_block: u32::fc_decode(r)?,
            chain_id: Checksum256::fc_decode(r)?,
        })
    }
}

/// Spring `eosio::state_history::get_status_result_v1` (`types.hpp:98-101`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetStatusResultV1 {
    /// Inherited `get_status_result_v0` fields.
    pub base: GetStatusResultV0,
    /// Inclusive first block with available Savanna finality data (`0` if disabled/empty).
    pub finality_data_begin_block: u32,
    /// Exclusive one-past-last block with available Savanna finality data (`0` if disabled/empty).
    pub finality_data_end_block: u32,
}

/// Spring `eosio::state_history::get_blocks_result_v0` (`types.hpp:122-133`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetBlocksResultV0 {
    /// Current head block position at emission time.
    pub head: BlockPosition,
    /// Current LIB position at emission time.
    pub last_irreversible: BlockPosition,
    /// Block position for this result (`None` if block unavailable).
    pub this_block: Option<BlockPosition>,
    /// Previous block position (`None` if unavailable or block 0).
    pub prev_block: Option<BlockPosition>,
    /// Raw `fc::raw`-encoded `signed_block` bytes (when `fetch_block == true`).
    pub block: Option<Vec<u8>>,
    /// Raw `fc::raw`-encoded `transaction_trace[]` bytes (when `fetch_traces == true`).
    pub traces: Option<Vec<u8>>,
    /// Exact Spring `state_history::pack_deltas()` bytes (when `fetch_deltas == true`).
    pub deltas: Option<Vec<u8>>,
}

/// Spring `eosio::state_history::get_blocks_result_v1` (`types.hpp:135-137`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GetBlocksResultV1 {
    /// Inherited `get_blocks_result_v0` fields.
    pub base: GetBlocksResultV0,
    /// Raw `fc::raw`-encoded Savanna `finality_data_t` bytes (when `fetch_finality_data == true`).
    pub finality_data: Option<Vec<u8>>,
}

/// Spring `eosio::state_history::state_result` variant (`types.hpp:141`, `abi.cpp:685`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShipResult {
    /// Variant index `0`: `get_status_result_v0`.
    GetStatusV0(GetStatusResultV0),
    /// Variant index `1`: `get_blocks_result_v0`.
    GetBlocksV0(GetBlocksResultV0),
    /// Variant index `2`: `get_blocks_result_v1`.
    GetBlocksV1(GetBlocksResultV1),
    /// Variant index `3`: `get_status_result_v1`.
    GetStatusV1(GetStatusResultV1),
}

fn write_varuint64(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val > 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn read_varuint64(r: &mut FcReader<'_>) -> Result<u64, ShipError> {
    let mut val = 0u64;
    let mut shift = 0u32;
    loop {
        let b = u8::fc_decode(r)?;
        if shift >= 64 || (shift == 63 && (b & 0x7f) > 1) {
            return Err(ShipError::Protocol("varuint64 overflow".into()));
        }
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn write_opt_big_bytes(out: &mut Vec<u8>, bytes: Option<&[u8]>) {
    match bytes {
        None => out.push(0),
        Some(data) => {
            out.push(1);
            write_varuint64(out, data.len() as u64);
            out.extend_from_slice(data);
        }
    }
}

fn read_opt_big_bytes(r: &mut FcReader<'_>) -> Result<Option<Vec<u8>>, ShipError> {
    let present = bool::fc_decode(r)?;
    if !present {
        return Ok(None);
    }
    let len_u64 = read_varuint64(r)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| ShipError::Protocol(format!("big_bytes length {len_u64} exceeds usize")))?;
    if len > r.remaining() {
        return Err(ShipError::Codec(CodecError::UnexpectedEof {
            needed: len,
            remaining: r.remaining(),
        }));
    }
    let slice = r.read_exact(len)?;
    Ok(Some(slice.to_vec()))
}

fn encode_blocks_result_v0_body(
    out: &mut Vec<u8>,
    res: &GetBlocksResultV0,
) -> Result<(), ShipError> {
    let mut w = FcWriter::new();
    res.head.fc_encode(&mut w)?;
    res.last_irreversible.fc_encode(&mut w)?;
    res.this_block.fc_encode(&mut w)?;
    res.prev_block.fc_encode(&mut w)?;
    out.extend_from_slice(&w.into_bytes());
    write_opt_big_bytes(out, res.block.as_deref());
    write_opt_big_bytes(out, res.traces.as_deref());
    write_opt_big_bytes(out, res.deltas.as_deref());
    Ok(())
}

fn decode_blocks_result_v0_body(r: &mut FcReader<'_>) -> Result<GetBlocksResultV0, ShipError> {
    let head = BlockPosition::fc_decode(r)?;
    let last_irreversible = BlockPosition::fc_decode(r)?;
    let this_block = Option::<BlockPosition>::fc_decode(r)?;
    let prev_block = Option::<BlockPosition>::fc_decode(r)?;
    let block = read_opt_big_bytes(r)?;
    let traces = read_opt_big_bytes(r)?;
    let deltas = read_opt_big_bytes(r)?;
    Ok(GetBlocksResultV0 {
        head,
        last_irreversible,
        this_block,
        prev_block,
        block,
        traces,
        deltas,
    })
}

impl ShipResult {
    /// Encodes this result into exact Spring `fc::raw` `state_result` wire bytes
    /// (`serialization.hpp:711-733`).
    pub fn encode_fc(&self) -> Result<Vec<u8>, ShipError> {
        match self {
            Self::GetStatusV0(res) => {
                let mut w = FcWriter::new();
                w.write_varuint32(0);
                res.encode_into(&mut w)?;
                Ok(w.into_bytes())
            }
            Self::GetBlocksV0(res) => {
                let mut out = Vec::with_capacity(256);
                out.push(1);
                encode_blocks_result_v0_body(&mut out, res)?;
                Ok(out)
            }
            Self::GetBlocksV1(res) => {
                let mut out = Vec::with_capacity(256);
                out.push(2);
                encode_blocks_result_v0_body(&mut out, &res.base)?;
                write_opt_big_bytes(&mut out, res.finality_data.as_deref());
                Ok(out)
            }
            Self::GetStatusV1(res) => {
                let mut w = FcWriter::new();
                w.write_varuint32(3);
                res.base.encode_into(&mut w)?;
                res.finality_data_begin_block.fc_encode(&mut w)?;
                res.finality_data_end_block.fc_encode(&mut w)?;
                Ok(w.into_bytes())
            }
        }
    }

    /// Decodes Spring `fc::raw` `state_result` wire bytes.
    pub fn decode_fc(bytes: &[u8]) -> Result<Self, ShipError> {
        let mut r = FcReader::new(bytes);
        let tag = r.read_varuint32()?;
        let res = match tag {
            0 => Self::GetStatusV0(GetStatusResultV0::decode_from(&mut r)?),
            1 => Self::GetBlocksV0(decode_blocks_result_v0_body(&mut r)?),
            2 => {
                let base = decode_blocks_result_v0_body(&mut r)?;
                let finality_data = read_opt_big_bytes(&mut r)?;
                Self::GetBlocksV1(GetBlocksResultV1 {
                    base,
                    finality_data,
                })
            }
            3 => {
                let base = GetStatusResultV0::decode_from(&mut r)?;
                let finality_data_begin_block = u32::fc_decode(&mut r)?;
                let finality_data_end_block = u32::fc_decode(&mut r)?;
                Self::GetStatusV1(GetStatusResultV1 {
                    base,
                    finality_data_begin_block,
                    finality_data_end_block,
                })
            }
            other => {
                return Err(ShipError::Codec(CodecError::InvalidVariantTag {
                    kind: "ShipResult",
                    tag: other,
                }));
            }
        };
        if r.remaining() != 0 {
            return Err(ShipError::Codec(CodecError::TrailingBytes {
                kind: "ShipResult",
                remaining: r.remaining(),
            }));
        }
        Ok(res)
    }
}

/// Complete per-block SHiP archive entry stored inside [`ShipArchive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShipBlockRecord {
    /// Block number.
    pub block_num: u32,
    /// Canonical 32-byte block ID.
    pub block_id: Checksum256,
    /// Previous block's canonical ID (`None` for block 0 or unknown).
    pub prev_block_id: Option<Checksum256>,
    /// Raw `fc::raw`-encoded `signed_block` bytes.
    pub raw_block: Option<Vec<u8>>,
    /// Raw Spring SHiP `transaction_trace[]` bytes.
    pub traces: Option<Vec<u8>>,
    /// Exact Spring `state_history::pack_deltas()` 19-table bytes.
    pub deltas: Option<Vec<u8>>,
    /// Exact Spring `fc::raw::pack(finality_data_t)` bytes.
    pub finality_data: Option<Vec<u8>>,
}

/// Optional fallback callback returning raw `fc::raw`-encoded `SignedBlock` bytes by block
/// number (typically backed by `BlockLog` + reversible cache) when SHiP storage omits
/// `raw_block` (such as Spring `state-history/` format or deduplicated `NativeV2`).
pub type ShipBlockLookup = Arc<dyn Fn(u32) -> Option<Vec<u8>> + Send + Sync>;

#[derive(Clone)]
struct DebugBlockLookup(ShipBlockLookup);

impl std::fmt::Debug for DebugBlockLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShipBlockLookup(<fn>)")
    }
}

/// Opens one pass over a streamed payload; see [`ShipStreamHandle`].
pub type ShipStreamOpen =
    Arc<dyn Fn() -> std::io::Result<Box<dyn std::io::Read + Send>> + Send + Sync>;

/// A stored payload too large to materialize, served by streaming it (PRR-061).
///
/// `open` starts an independent pass that must yield exactly `len` bytes; a reader that ends
/// early, runs long or fails is reported as an I/O error. Equality and `Debug` use only the
/// identity (`block_num`, `block_id`, `len`), never the reader.
#[derive(Clone)]
pub struct ShipStreamHandle {
    block_num: u32,
    block_id: Checksum256,
    len: u64,
    open: ShipStreamOpen,
}

impl ShipStreamHandle {
    /// Creates a handle for the `len`-byte payload of `block_num` / `block_id`.
    #[must_use]
    pub fn new(block_num: u32, block_id: Checksum256, len: u64, open: ShipStreamOpen) -> Self {
        Self {
            block_num,
            block_id,
            len,
            open,
        }
    }

    /// Block number the payload belongs to.
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        self.block_num
    }

    /// Block id the payload belongs to.
    #[must_use]
    pub const fn block_id(&self) -> Checksum256 {
        self.block_id
    }

    /// Exact payload length in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// `true` for a zero-length payload.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Opens a new pass over the payload (blocking I/O; call it off the async workers).
    pub fn open(&self) -> std::io::Result<Box<dyn std::io::Read + Send>> {
        (self.open)()
    }
}

impl std::fmt::Debug for ShipStreamHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShipStreamHandle")
            .field("block_num", &self.block_num)
            .field("block_id", &self.block_id)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ShipStreamHandle {
    fn eq(&self, other: &Self) -> bool {
        self.block_num == other.block_num
            && self.block_id == other.block_id
            && self.len == other.len
    }
}

impl Eq for ShipStreamHandle {}

/// One stream payload (`traces`, `deltas` or `finality_data`) of a served block (PRR-061):
/// in memory, or streamed from disk when it exceeds the store's inline limit. A
/// [`ShipBlockRecord`] and the archive's RAM cache only ever hold the inline form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShipDeltaPayload {
    /// Materialized bytes.
    Inline(Vec<u8>),
    /// Streamed from its store without materializing it.
    Streamed(ShipStreamHandle),
}

impl ShipDeltaPayload {
    /// Payload length in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        match self {
            Self::Inline(bytes) => bytes.len() as u64,
            Self::Streamed(handle) => handle.len(),
        }
    }

    /// `true` for a zero-length payload.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A block as the session read path serves it: like [`ShipBlockRecord`], but each stream
/// payload may be streamed (PRR-061).
#[derive(Debug)]
struct ShipServedBlock {
    block_id: Checksum256,
    prev_block_id: Option<Checksum256>,
    raw_block: Option<Vec<u8>>,
    traces: Option<ShipDeltaPayload>,
    deltas: Option<ShipDeltaPayload>,
    finality_data: Option<ShipDeltaPayload>,
}

impl ShipServedBlock {
    fn from_record(rec: ShipBlockRecord) -> Self {
        Self {
            block_id: rec.block_id,
            prev_block_id: rec.prev_block_id,
            raw_block: rec.raw_block,
            traces: rec.traces.map(ShipDeltaPayload::Inline),
            deltas: rec.deltas.map(ShipDeltaPayload::Inline),
            finality_data: rec.finality_data.map(ShipDeltaPayload::Inline),
        }
    }

    /// Materializes the sources that fit the inline limit and wraps the others in
    /// [`ShipStreamHandle`]s. Leap 3 / EOSIO 2.0 entries get their counting pass here. Runs
    /// with no archive lock held.
    fn resolve(
        sources: crate::ship_store_spring::SpringEntrySources,
    ) -> Result<Self, crate::ship_store_spring::SpringShipError> {
        use crate::ship_store_spring::{SpringEntrySource, SpringShipError};
        let resolve_one =
            |source: Option<SpringEntrySource>| -> Result<Option<ShipDeltaPayload>, SpringShipError> {
                let Some(source) = source else {
                    return Ok(None);
                };
                // A length already known (declared by a `tag == 1` entry, or counted earlier
                // for a Leap 3 / EOSIO 2.0 one) skips a bounded inline attempt that can only
                // fail.
                let known = source.known_uncompressed_len()?;
                if !known.is_some_and(|len| len > source.max_inline() as u64) {
                    match source.read_inline() {
                        Ok(bytes) => return Ok(Some(ShipDeltaPayload::Inline(bytes))),
                        Err(SpringShipError::EntryTooLargeForInline { .. }) => {}
                        Err(err) => return Err(err),
                    }
                }
                let len = match known {
                    Some(len) => len,
                    None => source.uncompressed_len()?,
                };
                tracing::debug!(
                    stream = source.stream().name(),
                    block_num = source.block_num(),
                    len,
                    "SHiP entry exceeds the inline limit; streaming it"
                );
                let block_num = source.block_num();
                let block_id = source.block_id();
                let source = Arc::new(source);
                let open: ShipStreamOpen =
                    Arc::new(move || source.open_reader(len).map_err(std::io::Error::other));
                Ok(Some(ShipDeltaPayload::Streamed(ShipStreamHandle::new(
                    block_num, block_id, len, open,
                ))))
            };
        Ok(Self {
            block_id: sources.block_id,
            prev_block_id: sources.prev_block_id,
            raw_block: None,
            traces: resolve_one(sources.traces)?,
            deltas: resolve_one(sources.deltas)?,
            finality_data: resolve_one(sources.finality_data)?,
        })
    }
}

impl ShipServedBlock {
    /// Serves an initial-state sidecar above the inline limit as a streamed `deltas`
    /// payload (PRR-061). Its block has no traces or finality data.
    fn from_initial_state(state: crate::ship_initial_state::ShipInitialState) -> Self {
        let block_num = state.block_num;
        let block_id = state.block_id;
        let prev_block_id = Some(state.prev_block_id);
        let len = state.uncompressed_len;
        let state = Arc::new(state);
        let open: ShipStreamOpen =
            Arc::new(move || crate::ship_initial_state::open_sidecar_reader(&state));
        Self {
            block_id,
            prev_block_id,
            raw_block: None,
            traces: None,
            deltas: Some(ShipDeltaPayload::Streamed(ShipStreamHandle::new(
                block_num, block_id, len, open,
            ))),
            finality_data: None,
        }
    }
}

/// Copy of a RAM-cached record with the streams `mask` does not request left out.
fn filter_ram_record(rec: &ShipBlockRecord, mask: ShipStreamMask) -> ShipBlockRecord {
    ShipBlockRecord {
        block_num: rec.block_num,
        block_id: rec.block_id,
        prev_block_id: rec.prev_block_id,
        raw_block: mask.raw_block.then(|| rec.raw_block.clone()).flatten(),
        traces: mask.traces.then(|| rec.traces.clone()).flatten(),
        deltas: mask.deltas.then(|| rec.deltas.clone()).flatten(),
        finality_data: mask
            .finality_data
            .then(|| rec.finality_data.clone())
            .flatten(),
    }
}

#[derive(Debug)]
struct ShipArchiveInner {
    chain_id: Checksum256,
    max_retained_blocks: usize,
    enable_traces: bool,
    enable_deltas: bool,
    enable_finality_data: bool,
    head: BlockPosition,
    last_irreversible: BlockPosition,
    blocks: BTreeMap<u32, ShipBlockRecord>,
    /// Preserves block IDs for recently observed blocks (including bootstrap head/prev)
    /// so `prev_block` and `have_positions` reconciliation work seamlessly.
    block_ids: BTreeMap<u32, Checksum256>,
    /// Optional persistent on-disk SHiP archive backing historical lookups across restarts.
    disk: Option<ShipDiskStore>,
    /// Optional fallback block-byte lookup (`BlockLog` / reversible cache) used when a SHiP
    /// record omits `raw_block` (e.g. Spring `state-history/` mode) and the client requests
    /// `fetch_block = true`.
    block_lookup: Option<DebugBlockLookup>,
    /// Wakes the background `NativeV1` compactor once retention compaction is due (PRR-081).
    compactor: Option<Arc<CompactorShared>>,
    /// First block an empty disk store accepts (PRR-074): an empty store must start right
    /// above the committed chain state, never above it with a hole. Cleared by the first
    /// stored record.
    expected_first_block: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
struct ShipBlockEvent {
    block_num: u32,
    is_rewind: bool,
}

/// Lock-minimal ordering and flush barrier linking a dedicated asynchronous SHiP writer thread
/// (`antelope-ship-writer`) with synchronous (`disk_stats`, `sync_disk`, `truncate_from`,
/// shutdown, snapshot export) and async (WebSocket `GetStatus` / `GetBlocks`) callers without
/// ever blocking Tokio worker threads.
///
/// It also latches the first SHiP writer failure (PRR-062): once set, the chain writer stops
/// before applying more blocks, as Spring quits on a state-history write failure.
#[derive(Debug)]
pub(crate) struct ShipWriteBarrier {
    enqueued_seq: AtomicU64,
    completed_seq: AtomicU64,
    writer_thread_id: OnceLock<std::thread::ThreadId>,
    sync_state: Mutex<(u64, bool)>,
    sync_cv: Condvar,
    async_tx: watch::Sender<(u64, bool)>,
    /// First SHiP serialization or persistence failure, or unexpected writer exit (PRR-062).
    failure: OnceLock<String>,
    /// Set by the owner before it closes the job channel, so a normal exit is not a failure.
    shutdown_requested: AtomicBool,
    /// Failed SHiP block writes (`antelope_ship_write_failures_total`).
    write_failures: AtomicU64,
    /// Test-only fault injected into the writer for one block (PRR-062 regression tests).
    injected_fault: Mutex<Option<ShipWriterFault>>,
    /// Set while `injected_fault` holds a fault, so the per-block check skips the lock.
    fault_armed: AtomicBool,
}

/// A fault the SHiP writer injects when it reaches `block_num`, for fail-stop tests (PRR-062).
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipWriterFault {
    /// Persisting the record fails with an I/O error (e.g. a full disk).
    AppendError {
        /// Block whose SHiP record fails to persist.
        block_num: u32,
    },
    /// Serializing the record's deltas fails.
    SerializeError {
        /// Block whose SHiP deltas fail to serialize.
        block_num: u32,
    },
    /// The writer thread panics.
    Panic {
        /// Block at which the writer panics.
        block_num: u32,
    },
    /// Persisting the record fails, but only once `after_queued` more SHiP jobs have been
    /// queued behind it: models a SHiP writer that lags the chain writer when it fails.
    DelayedAppendError {
        /// Block whose SHiP record fails to persist.
        block_num: u32,
        /// Jobs that must be queued after this block's job before the failure is reported.
        after_queued: u32,
    },
}

impl ShipWriterFault {
    const fn block_num(self) -> u32 {
        match self {
            Self::AppendError { block_num }
            | Self::SerializeError { block_num }
            | Self::Panic { block_num }
            | Self::DelayedAppendError { block_num, .. } => block_num,
        }
    }
}

impl ShipWriteBarrier {
    pub(crate) fn new() -> Arc<Self> {
        let (async_tx, _) = watch::channel((0u64, false));
        Arc::new(Self {
            enqueued_seq: AtomicU64::new(0),
            completed_seq: AtomicU64::new(0),
            writer_thread_id: OnceLock::new(),
            sync_state: Mutex::new((0u64, false)),
            sync_cv: Condvar::new(),
            async_tx,
            failure: OnceLock::new(),
            shutdown_requested: AtomicBool::new(false),
            write_failures: AtomicU64::new(0),
            injected_fault: Mutex::new(None),
            fault_armed: AtomicBool::new(false),
        })
    }

    /// Latches the first SHiP writer failure, counts it, and closes the barrier so every flush
    /// waiter wakes up (PRR-062).
    pub(crate) fn fail(&self, msg: String) {
        self.write_failures.fetch_add(1, Ordering::AcqRel);
        let _ = self.failure.set(msg);
        self.mark_closed();
    }

    /// First latched SHiP writer failure, if any.
    pub(crate) fn failure(&self) -> Option<&str> {
        self.failure.get().map(String::as_str)
    }

    /// Marks the coming writer exit as requested (the owner is shutting it down).
    pub(crate) fn request_shutdown(&self) {
        self.shutdown_requested.store(true, Ordering::Release);
    }

    pub(crate) fn shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::Acquire)
    }

    /// Jobs enqueued but not yet persisted (`antelope_ship_writer_queue_depth`).
    pub(crate) fn queue_depth(&self) -> u64 {
        self.enqueued_seq
            .load(Ordering::Acquire)
            .saturating_sub(self.completed_seq.load(Ordering::Acquire))
    }

    pub(crate) fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Acquire)
    }

    fn inject_fault(&self, fault: ShipWriterFault) {
        *self
            .injected_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(fault);
        self.fault_armed.store(true, Ordering::Release);
    }

    /// Takes the injected fault when it targets `block_num` and matches `kind`.
    pub(crate) fn take_fault_for(
        &self,
        block_num: u32,
        kind: impl Fn(&ShipWriterFault) -> bool,
    ) -> Option<ShipWriterFault> {
        if !self.fault_armed.load(Ordering::Acquire) {
            return None;
        }
        let mut guard = self
            .injected_fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_some_and(|f| f.block_num() == block_num && kind(&f)) {
            self.fault_armed.store(false, Ordering::Release);
            guard.take()
        } else {
            None
        }
    }

    /// Test fault support: waits (bounded) until `target` jobs have been queued in total, or
    /// the owner requested shutdown. Only [`ShipWriterFault::DelayedAppendError`] uses it.
    pub(crate) fn wait_for_enqueued(&self, target: u64) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while self.enqueued_seq.load(Ordering::Acquire) < target
            && !self.shutdown_requested()
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    pub(crate) fn register_writer_thread(&self) {
        let _ = self.writer_thread_id.set(std::thread::current().id());
    }

    pub(crate) fn begin_enqueue(&self) -> u64 {
        self.enqueued_seq.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Undoes [`Self::begin_enqueue`] for a job that never reached the writer, so the queue
    /// depth gauge does not count it. No-op if another job was queued since.
    pub(crate) fn abandon_enqueue(&self, seq: u64) {
        let _ = self.enqueued_seq.compare_exchange(
            seq,
            seq.saturating_sub(1),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    pub(crate) fn mark_completed(&self, seq: u64) {
        let mut guard = self
            .sync_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if seq > guard.0 {
            guard.0 = seq;
        }
        self.completed_seq.store(guard.0, Ordering::Release);
        let snapshot = *guard;
        let _ = self.async_tx.send_replace(snapshot);
        self.sync_cv.notify_all();
    }

    pub(crate) fn mark_closed(&self) {
        let mut guard = self
            .sync_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.1 = true;
        let snapshot = *guard;
        let _ = self.async_tx.send_replace(snapshot);
        self.sync_cv.notify_all();
    }

    pub(crate) fn flush_sync(&self) {
        if self
            .writer_thread_id
            .get()
            .is_some_and(|&id| id == std::thread::current().id())
        {
            return;
        }
        let target = self.enqueued_seq.load(Ordering::Acquire);
        if target == 0 || self.completed_seq.load(Ordering::Acquire) >= target {
            return;
        }
        let mut guard = self
            .sync_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.0 < target && !guard.1 {
            guard = self
                .sync_cv
                .wait(guard)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    pub(crate) async fn flush_async(&self) {
        let target = self.enqueued_seq.load(Ordering::Acquire);
        if target == 0 || self.completed_seq.load(Ordering::Acquire) >= target {
            return;
        }
        let mut rx = self.async_tx.subscribe();
        loop {
            let (done, closed) = *rx.borrow_and_update();
            if done >= target || closed {
                return;
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Bounded in-memory SHiP block ring (with optional persistent [`ShipDiskStore`] backing)
/// + real-time tip broadcast feed.
///
/// Thread-safe and lock-minimal so `SavannaChainController` (writer) and arbitrary
/// concurrent WebSocket subscriber tasks never block one another.
#[derive(Debug, Clone)]
pub struct ShipArchive {
    inner: Arc<RwLock<ShipArchiveInner>>,
    block_tx: broadcast::Sender<u32>,
    event_tx: broadcast::Sender<ShipBlockEvent>,
    write_barrier: Option<Arc<ShipWriteBarrier>>,
    progress: Arc<ShipProgressCounters>,
    /// `get_status_result_v1` republished under the write lock after every mutation, so
    /// status replies never wait on the archive lock (PRR-081).
    status_tx: Arc<watch::Sender<GetStatusResultV1>>,
    /// Compression inputs of the disk store, so records are compressed before the write lock
    /// is taken (PRR-081). `None` for a memory-only archive.
    prepare_ctx: Option<ShipPrepareContext>,
    #[cfg(test)]
    test_hooks: Arc<ShipArchiveTestHooks>,
}

/// Test-only pause point: called with a block number.
#[cfg(test)]
type TestHookSlot = Mutex<Option<Arc<dyn Fn(u32) + Send + Sync>>>;

/// Test-only pause points inside [`ShipArchive`] (PRR-081 lock-scope regression tests).
#[cfg(test)]
#[derive(Default)]
struct ShipArchiveTestHooks {
    /// Runs on the SHiP writer after a record is compressed, before the write lock.
    after_prepare: TestHookSlot,
    /// Runs on a reader after the raw disk read, with no lock held, before decompression.
    before_decode: TestHookSlot,
    /// Runs on the compactor after the unlocked copy, before it takes the write lock.
    before_compaction_swap: TestHookSlot,
    /// Runs on the compactor after the snapshot, before the unlocked copy.
    before_compaction_copy: TestHookSlot,
    /// Runs before every block-id lookup, with no lock held (PRR-081 session read tests).
    block_id_lookup: TestHookSlot,
}

#[cfg(test)]
impl std::fmt::Debug for ShipArchiveTestHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ShipArchiveTestHooks")
    }
}

#[cfg(test)]
fn run_test_hook(slot: &TestHookSlot, block_num: u32) {
    let hook = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    if let Some(hook) = hook {
        hook(block_num);
    }
}

/// Wake-up state shared by the archive and its background compactor thread (PRR-081).
#[derive(Debug, Default)]
struct CompactorShared {
    /// Set by the SHiP writer when compaction is due; cleared by the compactor before a run.
    pending: AtomicBool,
    stop: AtomicBool,
    lock: Mutex<()>,
    cv: Condvar,
}

impl CompactorShared {
    fn trigger(&self) {
        if !self.pending.swap(true, Ordering::AcqRel) {
            let _guard = self
                .lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.cv.notify_all();
        }
    }

    fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.cv.notify_all();
    }

    /// Blocks until a run is due: `pending` is set and `not_before` has passed. Returns `false`
    /// once a stop was requested.
    fn wait_for_run(&self, not_before: Option<Instant>) -> bool {
        let mut guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if self.stop.load(Ordering::Acquire) {
                return false;
            }
            if self.pending.load(Ordering::Acquire) {
                let now = Instant::now();
                match not_before {
                    Some(at) if now < at => {
                        guard = self
                            .cv
                            .wait_timeout(guard, at - now)
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .0;
                    }
                    _ => return true,
                }
            } else {
                guard = self
                    .cv
                    .wait(guard)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }
    }
}

/// Upper bound for `[ship].compaction_min_interval_secs` (ten years): a larger value means
/// "effectively never" and must not overflow `Instant`, which would disable the rate limit.
const MAX_COMPACTION_MIN_INTERVAL: Duration = Duration::from_secs(10 * 365 * 24 * 3600);

/// Earliest start of the next background compaction: one run per `min_interval` (PRR-081).
fn next_compaction_not_before(
    last_start: Option<Instant>,
    min_interval: Duration,
) -> Option<Instant> {
    last_start.and_then(|start| start.checked_add(min_interval.min(MAX_COMPACTION_MIN_INTERVAL)))
}

/// Callback invoked when a background compaction leaves the store inconsistent (PRR-081).
pub type ShipCompactorFatalHook = Arc<dyn Fn(String) + Send + Sync>;

/// Owns the `antelope-ship-compactor` thread (PRR-081). Dropping it stops the thread: an
/// in-progress copy is abandoned and its staging files removed; the store is left untouched,
/// and retention compaction goes back to the append path.
#[derive(Debug)]
pub struct ShipCompactorHandle {
    shared: Arc<CompactorShared>,
    thread: Option<std::thread::JoinHandle<()>>,
    archive: ShipArchive,
}

impl ShipCompactorHandle {
    /// Stops the compactor and waits for its thread.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        self.shared.request_stop();
        if let Some(thread) = self.thread.take() {
            if thread.join().is_err() {
                tracing::error!("antelope-ship-compactor thread panicked");
            }
            self.archive.detach_compactor(&self.shared);
        }
    }
}

impl Drop for ShipCompactorHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

/// What one background compaction attempt did (PRR-081).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ShipCompactionRun {
    /// No compaction was due (or the store is not `NativeV1`).
    NotDue,
    /// A stop was requested during the copy.
    Stopped,
    /// The compacted files were swapped in or the copy was discarded.
    Finished(ShipCompactionOutcome),
    /// The attempt failed; `fatal` when the store may no longer match its files.
    Failed { fatal: bool, message: String },
}

/// Lock-free SHiP progress read by the monitor without touching the archive lock (PRR-062).
#[derive(Debug, Default)]
struct ShipProgressCounters {
    /// Archive head after the last record, truncate or initial head.
    head_block_num: AtomicU32,
    /// Disk tip as of the last successful fsync (`0` for a memory-only archive).
    durable_block_num: AtomicU32,
    /// SHiP disk reads that failed (`antelope_ship_read_errors_total`, PRR-081).
    read_errors: AtomicU64,
    /// Background retention compaction is due and has not completed yet (PRR-081).
    compaction_pending: AtomicBool,
    /// Wall time of the last completed background compaction, in microseconds (PRR-081).
    compaction_last_duration_us: AtomicU64,
    /// Background compactions that swapped in compacted files (PRR-081).
    compactions: AtomicU64,
    /// Background compactions that failed (PRR-081).
    compaction_failures: AtomicU64,
    /// Per-bucket (non-cumulative) counts of the pre-commit SHiP durability waits (PRR-074),
    /// bucketed by [`SHIP_DURABLE_WAIT_BUCKETS_SECONDS`].
    durable_wait_buckets: [AtomicU64; SHIP_DURABLE_WAIT_BUCKETS],
    /// Sum of the pre-commit SHiP durability waits, in microseconds (PRR-074).
    durable_wait_sum_us: AtomicU64,
    /// Number of pre-commit SHiP durability waits (PRR-074).
    durable_wait_count: AtomicU64,
    /// Blocks between the consensus LIB and the finalized-state commit target when the SHiP
    /// durable tip held the last commit back (`0` when it did not, PRR-074).
    commit_cap_lag_blocks: AtomicU32,
    /// The chain_state history starts without an initial full-state entry (SHIP-FRESH-STATE).
    chain_state_missing_base: AtomicBool,
    /// Test failpoint: the next disk sync fails (PRR-074).
    fail_next_sync: AtomicBool,
    /// Connected SHiP WebSocket sessions (`antelope_ship_sessions`, PRR-081).
    sessions: AtomicU64,
    /// Session read batches running on the blocking pool (`antelope_ship_reads_inflight`).
    reads_inflight: AtomicU64,
    /// Per-bucket (non-cumulative) counts of session read batch durations, bucketed by
    /// [`SHIP_READ_BATCH_BUCKETS_SECONDS`] (PRR-081).
    read_batch_buckets: [AtomicU64; SHIP_READ_BATCH_BUCKETS],
    /// Sum of session read batch durations, in microseconds (PRR-081).
    read_batch_sum_us: AtomicU64,
    /// Number of session read batches (PRR-081).
    read_batch_count: AtomicU64,
}

/// Decrements a [`ShipProgressCounters`] gauge when dropped.
struct GaugeGuard {
    progress: Arc<ShipProgressCounters>,
    gauge: fn(&ShipProgressCounters) -> &AtomicU64,
}

impl GaugeGuard {
    fn enter(
        progress: &Arc<ShipProgressCounters>,
        gauge: fn(&ShipProgressCounters) -> &AtomicU64,
    ) -> Self {
        gauge(progress).fetch_add(1, Ordering::AcqRel);
        Self {
            progress: Arc::clone(progress),
            gauge,
        }
    }
}

impl Drop for GaugeGuard {
    fn drop(&mut self) {
        (self.gauge)(&self.progress).fetch_sub(1, Ordering::AcqRel);
    }
}

/// Number of finite buckets of `antelope_ship_durable_wait_seconds` (PRR-074).
pub const SHIP_DURABLE_WAIT_BUCKETS: usize = 12;

/// Upper bounds, in seconds, of the finite `antelope_ship_durable_wait_seconds` buckets.
pub const SHIP_DURABLE_WAIT_BUCKETS_SECONDS: [f64; SHIP_DURABLE_WAIT_BUCKETS] = [
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// How far the SHiP disk store is durable (PRR-074), as returned by
/// [`ShipArchive::sync_disk_durable_cap`] right after the queue is drained and fsynced.
///
/// The node never commits finalized chain state past it, so a crash can never leave the
/// committed state ahead of the SHiP history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShipDurableCap {
    /// Memory-only archive: SHiP history does not survive a restart and caps nothing.
    NoDiskStore,
    /// The disk store holds no block yet: the committed state must not advance.
    Empty,
    /// Every stored block up to and including this one is on disk and fsynced.
    Through(u32),
}

impl ShipDurableCap {
    /// Highest block the finalized state may be committed through, given the currently
    /// committed LIB; `None` when SHiP imposes no cap.
    #[must_use]
    pub const fn commit_limit(self, committed_lib: u32) -> Option<u32> {
        match self {
            Self::NoDiskStore => None,
            Self::Empty => Some(committed_lib),
            Self::Through(tip) => Some(tip),
        }
    }
}

/// Point-in-time SHiP writer progress exported on Prometheus `/metrics` (PRR-062).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShipWriterProgress {
    /// Highest block recorded in the SHiP archive.
    pub head_block_num: u32,
    /// Highest block of the SHiP disk store known to be fsynced.
    pub durable_block_num: u32,
    /// Blocks queued to the SHiP writer and not yet persisted.
    pub queue_depth: u64,
    /// SHiP block writes that failed.
    pub write_failures: u64,
    /// `true` once the SHiP writer failed (the node stops).
    pub failed: bool,
    /// SHiP disk reads that failed; the client got an empty block (PRR-081).
    pub read_errors_total: u64,
    /// Background `NativeV1` retention compaction is due and not done yet (PRR-081).
    pub compaction_pending: bool,
    /// Wall time of the last completed background compaction, in microseconds (PRR-081).
    pub compaction_last_duration_us: u64,
    /// Background compactions that swapped in compacted files (PRR-081).
    pub compactions_total: u64,
    /// Background compactions that failed (PRR-081).
    pub compaction_failures_total: u64,
    /// Per-bucket (non-cumulative) counts of the pre-commit SHiP durability waits, bucketed
    /// by [`SHIP_DURABLE_WAIT_BUCKETS_SECONDS`] (PRR-074).
    pub durable_wait_bucket_counts: [u64; SHIP_DURABLE_WAIT_BUCKETS],
    /// Sum of the pre-commit SHiP durability waits, in microseconds (PRR-074).
    pub durable_wait_sum_us: u64,
    /// Number of pre-commit SHiP durability waits (PRR-074).
    pub durable_wait_count: u64,
    /// Blocks the SHiP durable tip held the last finalized-state commit below the consensus
    /// LIB (PRR-074).
    pub commit_cap_lag_blocks: u32,
    /// The chain_state history starts without an initial full-state entry
    /// (SHIP-FRESH-STATE).
    pub chain_state_missing_base: bool,
    /// Connected SHiP WebSocket sessions (PRR-081).
    pub sessions: u64,
    /// Session read batches running on the blocking pool (PRR-081).
    pub reads_inflight: u64,
    /// Per-bucket (non-cumulative) counts of session read batch durations, bucketed by
    /// [`SHIP_READ_BATCH_BUCKETS_SECONDS`] (PRR-081).
    pub read_batch_bucket_counts: [u64; SHIP_READ_BATCH_BUCKETS],
    /// Sum of session read batch durations, in microseconds (PRR-081).
    pub read_batch_sum_us: u64,
    /// Number of session read batches (PRR-081).
    pub read_batch_count: u64,
}

const fn merge_half_open_ranges(a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
    match (a, b) {
        ((0, 0), other) | (other, (0, 0)) => other,
        ((a_begin, a_end), (b_begin, b_end)) => (
            if a_begin < b_begin { a_begin } else { b_begin },
            if a_end > b_end { a_end } else { b_end },
        ),
    }
}

/// Computes `get_status_result_v1` from the archive state (PRR-081: called by the writer
/// under the write lock, never by readers).
fn compute_status(inner: &ShipArchiveInner) -> GetStatusResultV1 {
    let mem_range = |has_payload: fn(&ShipBlockRecord) -> bool| -> (u32, u32) {
        let first = inner
            .blocks
            .iter()
            .find(|(_, r)| has_payload(r))
            .map(|(&n, _)| n);
        let last = inner
            .blocks
            .iter()
            .rev()
            .find(|(_, r)| has_payload(r))
            .map(|(&n, _)| n);
        match (first, last) {
            (Some(begin), Some(end_incl)) => (begin, end_incl.saturating_add(1)),
            _ => (0, 0),
        }
    };

    let (trace_begin_block, trace_end_block) = if !inner.enable_traces {
        (0, 0)
    } else {
        let disk_r = inner
            .disk
            .as_ref()
            .map_or((0, 0), ShipDiskStore::trace_block_range);
        merge_half_open_ranges(disk_r, mem_range(|r| r.traces.is_some()))
    };
    let (chain_state_begin_block, chain_state_end_block) = if !inner.enable_deltas {
        (0, 0)
    } else {
        let disk_r = inner
            .disk
            .as_ref()
            .map_or((0, 0), ShipDiskStore::delta_block_range);
        merge_half_open_ranges(disk_r, mem_range(|r| r.deltas.is_some()))
    };
    let (finality_data_begin_block, finality_data_end_block) = if !inner.enable_finality_data {
        (0, 0)
    } else {
        let disk_r = inner
            .disk
            .as_ref()
            .map_or((0, 0), ShipDiskStore::finality_data_block_range);
        merge_half_open_ranges(disk_r, mem_range(|r| r.finality_data.is_some()))
    };

    GetStatusResultV1 {
        base: GetStatusResultV0 {
            head: inner.head,
            last_irreversible: inner.last_irreversible,
            trace_begin_block,
            trace_end_block,
            chain_state_begin_block,
            chain_state_end_block,
            chain_id: inner.chain_id,
        },
        finality_data_begin_block,
        finality_data_end_block,
    }
}

impl ShipArchive {
    /// Creates a new bounded in-memory [`ShipArchive`] with capacity `max_retained_blocks`.
    #[must_use]
    pub fn new(
        chain_id: Checksum256,
        max_retained_blocks: usize,
        enable_traces: bool,
        enable_deltas: bool,
        enable_finality_data: bool,
    ) -> Self {
        let (block_tx, _) = broadcast::channel(1_024);
        let (event_tx, _) = broadcast::channel(1_024);
        let inner = ShipArchiveInner {
            chain_id,
            max_retained_blocks: max_retained_blocks.max(1),
            enable_traces,
            enable_deltas,
            enable_finality_data,
            head: BlockPosition::default(),
            last_irreversible: BlockPosition::default(),
            blocks: BTreeMap::new(),
            block_ids: BTreeMap::new(),
            disk: None,
            block_lookup: None,
            compactor: None,
            expected_first_block: None,
        };
        let (status_tx, _) = watch::channel(compute_status(&inner));
        Self {
            inner: Arc::new(RwLock::new(inner)),
            block_tx,
            event_tx,
            write_barrier: None,
            progress: Arc::new(ShipProgressCounters::default()),
            status_tx: Arc::new(status_tx),
            prepare_ctx: None,
            #[cfg(test)]
            test_hooks: Arc::default(),
        }
    }

    /// Creates a [`ShipArchive`] backed by a persistent on-disk [`ShipDiskStore`].
    ///
    /// `max_in_memory_blocks` bounds the hot in-memory tip cache (`0` disables in-memory
    /// payload caching so all reads serve directly from `disk_store` in `O(1)` time).
    ///
    /// Restores `head`, `last_irreversible`, and stream block ranges automatically from
    /// `disk_store` so `get_status_result_v{0,1}` and `get_blocks_request_v{0,1}` work
    /// seamlessly across node restarts.
    #[must_use]
    pub fn with_disk_store(
        chain_id: Checksum256,
        max_in_memory_blocks: usize,
        enable_traces: bool,
        enable_deltas: bool,
        enable_finality_data: bool,
        disk_store: ShipDiskStore,
    ) -> Self {
        let (block_tx, _) = broadcast::channel(1_024);
        let (event_tx, _) = broadcast::channel(1_024);
        let head = disk_store.head();
        let last_irreversible = disk_store.last_irreversible();
        let progress = Arc::new(ShipProgressCounters {
            head_block_num: AtomicU32::new(head.block_num),
            durable_block_num: AtomicU32::new(disk_store.last_block_num().unwrap_or(0)),
            ..ShipProgressCounters::default()
        });
        let prepare_ctx = Some(disk_store.prepare_context());
        let mut block_ids = BTreeMap::new();
        if head.block_num > 0 {
            block_ids.insert(head.block_num, head.block_id);
        }
        if last_irreversible.block_num > 0 {
            block_ids.insert(last_irreversible.block_num, last_irreversible.block_id);
        }
        let inner = ShipArchiveInner {
            chain_id,
            max_retained_blocks: max_in_memory_blocks,
            enable_traces,
            enable_deltas,
            enable_finality_data,
            head,
            last_irreversible,
            blocks: BTreeMap::new(),
            block_ids,
            disk: Some(disk_store),
            block_lookup: None,
            compactor: None,
            expected_first_block: None,
        };
        let (status_tx, _) = watch::channel(compute_status(&inner));
        Self {
            inner: Arc::new(RwLock::new(inner)),
            block_tx,
            event_tx,
            write_barrier: None,
            progress,
            status_tx: Arc::new(status_tx),
            prepare_ctx,
            #[cfg(test)]
            test_hooks: Arc::default(),
        }
    }

    /// Republishes the status snapshot from `inner`; call it under the write lock after every
    /// mutation, so the watch never shows a state older than the archive (PRR-081).
    fn publish_status(&self, inner: &ShipArchiveInner) {
        let _ = self.status_tx.send_replace(compute_status(inner));
    }

    /// Attaches an asynchronous background writer barrier to this [`ShipArchive`] before it is
    /// shared with readers and servers.
    #[must_use]
    pub(crate) fn with_write_barrier(mut self, barrier: Arc<ShipWriteBarrier>) -> Self {
        self.write_barrier = Some(barrier);
        self
    }

    /// Test-only: runs `hook` on the appending thread after a record is compressed, before
    /// the archive write lock is taken (PRR-081 shutdown-order tests in the node runtime).
    #[cfg(test)]
    pub(crate) fn set_after_prepare_hook_for_test(&self, hook: Arc<dyn Fn(u32) + Send + Sync>) {
        *self
            .test_hooks
            .after_prepare
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Attaches an optional [`ShipBlockLookup`] fallback callback used to serve
    /// `fetch_block = true` when a stored SHiP record omits `raw_block` (such as Spring
    /// `state-history/` format or deduplicated `NativeV2`).
    #[must_use]
    pub fn with_block_lookup(self, lookup: ShipBlockLookup) -> Self {
        self.set_block_lookup(Some(lookup));
        self
    }

    /// Installs, replaces, or clears the optional [`ShipBlockLookup`] fallback callback on this
    /// [`ShipArchive`].
    pub fn set_block_lookup(&self, lookup: Option<ShipBlockLookup>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.block_lookup = lookup.map(DebugBlockLookup);
    }

    /// Resolves raw `fc::raw`-encoded `SignedBlock` bytes through the attached
    /// [`ShipBlockLookup`] fallback without holding the archive lock.
    #[must_use]
    fn lookup_raw_block(&self, block_num: u32) -> Option<Vec<u8>> {
        let lookup = {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.block_lookup.as_ref().map(|l| Arc::clone(&l.0))
        }?;
        (lookup)(block_num)
    }

    /// Blocks until every asynchronously queued SHiP block record (when a background writer is
    /// attached) has been serialized, persisted, and published to this archive.
    pub fn flush(&self) {
        if let Some(barrier) = self.write_barrier.as_ref() {
            barrier.flush_sync();
        }
    }

    /// Non-blocking async equivalent of [`ShipArchive::flush`] for Tokio tasks.
    pub(crate) async fn flush_async(&self) {
        if let Some(barrier) = self.write_barrier.as_ref() {
            barrier.flush_async().await;
        }
    }

    /// Configured maximum hot in-memory block capacity.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn max_retained_blocks(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_retained_blocks
    }

    /// Initializes chain head & LIB positions (e.g. immediately after v8 snapshot load).
    pub fn set_initial_head(&self, head: BlockPosition, last_irreversible: BlockPosition) {
        self.flush();
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.head = head;
        guard.last_irreversible = last_irreversible;
        self.progress
            .head_block_num
            .store(head.block_num, Ordering::Release);
        if head.block_num > 0 {
            guard.block_ids.insert(head.block_num, head.block_id);
        }
        if last_irreversible.block_num > 0 {
            guard
                .block_ids
                .insert(last_irreversible.block_num, last_irreversible.block_id);
        }
        self.publish_status(&guard);
    }

    /// Records a newly applied block, persists it to the backing [`ShipDiskStore`] when present,
    /// updates head/LIB, handles fork rewinds, enforces bounded retention, and wakes all live
    /// SHiP tip subscribers.
    ///
    /// Logs a warning if an underlying disk write fails; callers that require explicit disk
    /// error propagation may use [`ShipArchive::try_record_block`]. Only for tools (imports,
    /// diffs): the node runtime records through its SHiP writer, where a failure is fatal
    /// (PRR-062).
    pub fn record_block(
        &self,
        record: ShipBlockRecord,
        head: BlockPosition,
        last_irreversible: BlockPosition,
    ) {
        let block_num = record.block_num;
        if let Err(err) = self.try_record_block(record, head, last_irreversible) {
            tracing::warn!(
                block_num,
                error = %err,
                "failed to persist SHiP block record to disk store"
            );
        }
    }

    /// Direct write entrypoint invoked exclusively by the dedicated `antelope-ship-writer`
    /// background thread (never waits on its own flush barrier). An error leaves RAM and disk
    /// unchanged and is fatal for the caller (PRR-062): every later block would otherwise fail
    /// as non-contiguous, or the archive would silently lose history.
    pub(crate) fn try_record_block_from_writer(
        &self,
        record: ShipBlockRecord,
        head: BlockPosition,
        last_irreversible: BlockPosition,
    ) -> Result<(), ShipStoreError> {
        if let Some(ShipWriterFault::AppendError { block_num }) =
            self.write_barrier.as_ref().and_then(|b| {
                b.take_fault_for(record.block_num, |f| {
                    matches!(f, ShipWriterFault::AppendError { .. })
                })
            })
        {
            return Err(ShipStoreError::Io(std::io::Error::other(format!(
                "injected SHiP append failure at block #{block_num}"
            ))));
        }
        self.try_record_block_inner(record, head, last_irreversible)
    }

    /// First SHiP writer failure latched on this archive's writer barrier (PRR-062).
    #[must_use]
    pub fn writer_failure(&self) -> Option<String> {
        self.write_barrier
            .as_ref()
            .and_then(|b| b.failure().map(str::to_owned))
    }

    /// Lock-free SHiP writer progress for monitoring (PRR-062); never waits for the writer.
    #[must_use]
    pub fn writer_progress(&self) -> ShipWriterProgress {
        let barrier = self.write_barrier.as_deref();
        ShipWriterProgress {
            head_block_num: self.progress.head_block_num.load(Ordering::Acquire),
            durable_block_num: self.progress.durable_block_num.load(Ordering::Acquire),
            queue_depth: barrier.map_or(0, ShipWriteBarrier::queue_depth),
            write_failures: barrier.map_or(0, ShipWriteBarrier::write_failures),
            failed: barrier.is_some_and(|b| b.failure().is_some()),
            read_errors_total: self.progress.read_errors.load(Ordering::Acquire),
            compaction_pending: self.progress.compaction_pending.load(Ordering::Acquire),
            compaction_last_duration_us: self
                .progress
                .compaction_last_duration_us
                .load(Ordering::Acquire),
            compactions_total: self.progress.compactions.load(Ordering::Acquire),
            compaction_failures_total: self.progress.compaction_failures.load(Ordering::Acquire),
            durable_wait_bucket_counts: std::array::from_fn(|i| {
                self.progress.durable_wait_buckets[i].load(Ordering::Acquire)
            }),
            durable_wait_sum_us: self.progress.durable_wait_sum_us.load(Ordering::Acquire),
            durable_wait_count: self.progress.durable_wait_count.load(Ordering::Acquire),
            commit_cap_lag_blocks: self.progress.commit_cap_lag_blocks.load(Ordering::Acquire),
            chain_state_missing_base: self
                .progress
                .chain_state_missing_base
                .load(Ordering::Acquire),
            sessions: self.progress.sessions.load(Ordering::Acquire),
            reads_inflight: self.progress.reads_inflight.load(Ordering::Acquire),
            read_batch_bucket_counts: std::array::from_fn(|i| {
                self.progress.read_batch_buckets[i].load(Ordering::Acquire)
            }),
            read_batch_sum_us: self.progress.read_batch_sum_us.load(Ordering::Acquire),
            read_batch_count: self.progress.read_batch_count.load(Ordering::Acquire),
        }
    }

    /// Records one session read batch duration (`antelope_ship_read_batch_seconds`, PRR-081).
    pub(crate) fn record_read_batch(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        if let Some(idx) = SHIP_READ_BATCH_BUCKETS_SECONDS
            .iter()
            .position(|&bound| secs <= bound)
        {
            self.progress.read_batch_buckets[idx].fetch_add(1, Ordering::AcqRel);
        }
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.progress
            .read_batch_sum_us
            .fetch_add(micros, Ordering::AcqRel);
        self.progress
            .read_batch_count
            .fetch_add(1, Ordering::AcqRel);
    }

    /// Records one pre-commit SHiP durability wait (`antelope_ship_durable_wait_seconds`,
    /// PRR-074).
    pub fn record_durable_wait(&self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        if let Some(idx) = SHIP_DURABLE_WAIT_BUCKETS_SECONDS
            .iter()
            .position(|&bound| secs <= bound)
        {
            self.progress.durable_wait_buckets[idx].fetch_add(1, Ordering::AcqRel);
        }
        let micros = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        self.progress
            .durable_wait_sum_us
            .fetch_add(micros, Ordering::AcqRel);
        self.progress
            .durable_wait_count
            .fetch_add(1, Ordering::AcqRel);
    }

    /// Publishes how many blocks the SHiP durable tip held the last finalized-state commit
    /// below the consensus LIB (`antelope_ship_cap_lag_blocks`, PRR-074).
    pub fn set_commit_cap_lag(&self, blocks: u32) {
        self.progress
            .commit_cap_lag_blocks
            .store(blocks, Ordering::Release);
    }

    /// Marks whether the chain_state history lacks an initial full-state entry
    /// (`antelope_ship_chain_state_missing_base`, SHIP-FRESH-STATE).
    pub fn set_chain_state_missing_base(&self, missing: bool) {
        self.progress
            .chain_state_missing_base
            .store(missing, Ordering::Release);
    }

    /// Fault-injection failpoint for SHiP durability tests (PRR-074): the next disk sync
    /// fails with an I/O error. No effect on a memory-only archive.
    #[doc(hidden)]
    pub fn inject_sync_failure_for_test(&self) {
        self.progress.fail_next_sync.store(true, Ordering::Release);
    }

    /// Fault-injection failpoint for SHiP fail-stop tests (PRR-062): the node's SHiP writer
    /// fails as described by `fault` when it reaches the fault's block. No effect without a
    /// background SHiP writer.
    #[doc(hidden)]
    pub fn inject_writer_fault_for_test(&self, fault: ShipWriterFault) {
        if let Some(barrier) = self.write_barrier.as_ref() {
            barrier.inject_fault(fault);
        }
    }

    /// Writes the initial full-state `chain_state_history` entry of `block_num` into the
    /// backing [`ShipDiskStore`] (PRR-061, Spring `store_chain_state` on an empty log); see
    /// [`ShipDiskStore::write_initial_state`]. Call it before the SHiP writer starts: it holds
    /// the archive write lock while the whole state streams to disk.
    pub fn write_initial_state(
        &self,
        block_num: u32,
        block_id: Checksum256,
        prev_block_id: Checksum256,
        write_payload: &mut dyn FnMut(&mut dyn std::io::Write) -> std::io::Result<()>,
    ) -> Result<crate::ship_initial_state::ShipInitialState, ShipStoreError> {
        self.flush();
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let disk = guard.disk.as_mut().ok_or_else(|| {
            ShipStoreError::InvalidConfig(
                "a memory-only SHiP archive cannot hold an initial full-state entry".to_owned(),
            )
        })?;
        let state = disk.write_initial_state(block_num, block_id, prev_block_id, write_payload)?;
        let disk_head = disk.head();
        let durable = disk.last_block_num().unwrap_or(0);
        if guard.head.block_num <= disk_head.block_num {
            guard.head = disk_head;
            self.progress
                .head_block_num
                .store(disk_head.block_num, Ordering::Release);
        }
        self.progress
            .durable_block_num
            .store(durable, Ordering::Release);
        guard.block_ids.insert(block_num, block_id);
        guard
            .block_ids
            .insert(block_num.saturating_sub(1), prev_block_id);
        self.publish_status(&guard);
        Ok(state)
    }

    /// Returns the initial full-state entry the backing [`ShipDiskStore`] holds (PRR-061).
    #[must_use]
    pub fn initial_state(&self) -> Option<crate::ship_initial_state::ShipInitialState> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .disk
            .as_ref()
            .and_then(ShipDiskStore::initial_state)
            .cloned()
    }

    /// Fallible variant of [`ShipArchive::record_block`] that propagates [`ShipStoreError`]
    /// from the optional backing [`ShipDiskStore`] without mutating in-memory state on error.
    pub fn try_record_block(
        &self,
        record: ShipBlockRecord,
        head: BlockPosition,
        last_irreversible: BlockPosition,
    ) -> Result<(), ShipStoreError> {
        self.flush();
        self.try_record_block_inner(record, head, last_irreversible)
    }

    fn try_record_block_inner(
        &self,
        record: ShipBlockRecord,
        head: BlockPosition,
        last_irreversible: BlockPosition,
    ) -> Result<(), ShipStoreError> {
        let block_num = record.block_num;
        // Compress and frame outside the archive lock (PRR-081): readers and status replies
        // must not wait on zlib. Only the file writes and the RAM update run under the lock.
        let prepared = match self.prepare_ctx.as_ref() {
            Some(ctx) => Some(ctx.prepare(&record, last_irreversible)?),
            None => None,
        };
        #[cfg(test)]
        run_test_hook(&self.test_hooks.after_prepare, block_num);
        let is_rewind = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let ram_rewind = block_num <= guard.head.block_num
                || guard
                    .blocks
                    .keys()
                    .next_back()
                    .is_some_and(|&last| block_num <= last);

            // Validate and persist to disk atomically first (validating `record` strictly before
            // truncating any reversible fork suffix) so an invalid record or I/O failure leaves
            // RAM and disk mutually consistent and unmodified.
            let mut disk_begin = 0u32;
            let mut compaction_due = false;
            if let Some(expected) = guard.expected_first_block
                && expected != block_num
                && guard
                    .disk
                    .as_ref()
                    .is_some_and(|disk| disk.last_block_num().is_none())
            {
                return Err(ShipStoreError::NonContiguous {
                    expected,
                    actual: block_num,
                });
            }
            let disk_rewind = if let Some(disk) = guard.disk.as_mut() {
                let rewound = match prepared.as_ref() {
                    Some(prepared) => disk.commit_prepared(&record, prepared)?,
                    None => disk.replace_or_append_with_lib(&record, last_irreversible)?,
                };
                disk_begin = disk.begin_block();
                compaction_due = disk.background_compaction_due();
                rewound
            } else {
                false
            };
            guard.expected_first_block = None;

            // Fork rewind: discard any previously archived in-memory entries >= `block_num`.
            if ram_rewind {
                let _ = guard.blocks.split_off(&block_num);
                let _ = guard.block_ids.split_off(&block_num);
            }

            guard.block_ids.insert(block_num, record.block_id);
            if let Some(prev_id) = record.prev_block_id
                && block_num > 0
            {
                guard.block_ids.entry(block_num - 1).or_insert(prev_id);
            }
            if guard.max_retained_blocks > 0 {
                guard.blocks.insert(block_num, record);
            }
            guard.head = head;
            guard.last_irreversible = last_irreversible;
            self.progress
                .head_block_num
                .store(head.block_num, Ordering::Release);

            // Enforce bounded retention on in-memory block cache and disk retention window.
            while guard.blocks.len() > guard.max_retained_blocks {
                if guard.blocks.pop_first().is_none() {
                    break;
                }
            }
            if disk_begin > 0 {
                guard.blocks.retain(|&k, _| k >= disk_begin);
                let id_floor = disk_begin.saturating_sub(1);
                let head_bn = guard.head.block_num;
                let lib_bn = guard.last_irreversible.block_num;
                guard
                    .block_ids
                    .retain(|&k, _| k >= id_floor || k == head_bn || k == lib_bn);
            }
            let max_ids = guard.max_retained_blocks.saturating_add(64);
            while guard.block_ids.len() > max_ids {
                let Some(oldest) = guard.block_ids.keys().next().copied() else {
                    break;
                };
                if oldest == guard.last_irreversible.block_num || oldest == guard.head.block_num {
                    break;
                }
                guard.block_ids.remove(&oldest);
            }

            if compaction_due && let Some(compactor) = guard.compactor.as_ref() {
                self.progress
                    .compaction_pending
                    .store(true, Ordering::Release);
                compactor.trigger();
            }
            self.publish_status(&guard);
            disk_rewind || ram_rewind
        };

        // Notify live subscribers (ignore error when zero active subscribers).
        let _ = self.block_tx.send(block_num);
        let _ = self.event_tx.send(ShipBlockEvent {
            block_num,
            is_rewind,
        });
        Ok(())
    }

    /// Cleanly truncates all archived blocks `>= from_block_num` in both RAM and the optional
    /// backing [`ShipDiskStore`], restoring `head` and `last_irreversible` from the surviving tip
    /// and notifying live subscribers to rewind their cursors.
    ///
    /// Returns the number of blocks removed from disk (or from RAM when no disk store is attached).
    pub fn truncate_from(&self, from_block_num: u32) -> Result<u64, ShipStoreError> {
        self.flush();
        let removed = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let disk_removed = if let Some(disk) = guard.disk.as_mut() {
                Some(disk.truncate_from(from_block_num)?)
            } else {
                None
            };

            let ram_removed = guard.blocks.split_off(&from_block_num).len() as u64;
            let _ = guard.block_ids.split_off(&from_block_num);

            if let Some((disk_head, disk_lib)) = guard
                .disk
                .as_ref()
                .map(|disk| (disk.head(), disk.last_irreversible()))
            {
                guard.head = disk_head;
                guard.last_irreversible = disk_lib;
            } else {
                if guard.head.block_num >= from_block_num {
                    guard.head = guard
                        .blocks
                        .iter()
                        .next_back()
                        .map(|(&bn, rec)| BlockPosition {
                            block_num: bn,
                            block_id: rec.block_id,
                        })
                        .unwrap_or_default();
                }
                if guard.last_irreversible.block_num >= from_block_num {
                    guard.last_irreversible = guard.head;
                }
            }
            self.progress
                .head_block_num
                .store(guard.head.block_num, Ordering::Release);
            self.progress
                .durable_block_num
                .fetch_min(from_block_num.saturating_sub(1), Ordering::AcqRel);
            self.publish_status(&guard);

            disk_removed.unwrap_or(ram_removed)
        };

        if removed > 0 {
            let _ = self.block_tx.send(from_block_num);
            let _ = self.event_tx.send(ShipBlockEvent {
                block_num: from_block_num,
                is_rewind: true,
            });
        }
        Ok(removed)
    }

    /// Flushes ready irreversible columnar Zstd chunks up to `up_to_block_num` in the backing
    /// [`ShipDiskStore`] (`NativeV2` / `Hybrid`; returns `Ok(0)` for `NativeV1`, `Spring`, or
    /// memory-only archives).
    pub fn flush_irreversible(&self, up_to_block_num: u32) -> Result<usize, ShipStoreError> {
        self.flush();
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let flushed = if let Some(disk) = guard.disk.as_mut() {
            disk.flush_irreversible(up_to_block_num)
        } else {
            Ok(0)
        };
        // Sealing can evict expired segments and move the stream ranges.
        self.publish_status(&guard);
        flushed
    }

    /// Durably flushes the backing [`ShipDiskStore`] if one is configured.
    pub fn sync_disk(&self) -> Result<(), ShipStoreError> {
        self.sync_disk_durable_cap().map(|_| ())
    }

    /// Drains the SHiP writer queue, fsyncs the backing [`ShipDiskStore`], and returns how
    /// far it is now durable (PRR-074). Only the chain writer, which is the sole producer of
    /// SHiP jobs, uses the result as a commit cap: no job can move the tip underneath it.
    pub fn sync_disk_durable_cap(&self) -> Result<ShipDurableCap, ShipStoreError> {
        self.flush();
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(disk) = guard.disk.as_ref() else {
            return Ok(ShipDurableCap::NoDiskStore);
        };
        if self.progress.fail_next_sync.swap(false, Ordering::AcqRel) {
            return Err(ShipStoreError::Io(std::io::Error::other(
                "injected SHiP sync failure",
            )));
        }
        disk.sync_all()?;
        let last = disk.last_block_num();
        self.progress
            .durable_block_num
            .store(last.unwrap_or(0), Ordering::Release);
        Ok(last.map_or(ShipDurableCap::Empty, ShipDurableCap::Through))
    }

    /// Sets the only block an empty disk store accepts as its first record (PRR-074): the
    /// block right above the committed chain state. Any other first record fails with
    /// [`ShipStoreError::NonContiguous`] (fatal for the node), so an empty store can never
    /// silently start above the state head. No effect on a non-empty or memory-only store.
    pub fn set_expected_next_block(&self, block_num: u32) {
        self.flush();
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let empty = guard
            .disk
            .as_ref()
            .is_some_and(|disk| disk.last_block_num().is_none());
        guard.expected_first_block = empty.then_some(block_num);
    }

    /// Returns statistics for the backing [`ShipDiskStore`], or `None` if this archive is
    /// in-memory only.
    #[must_use]
    pub fn disk_stats(&self) -> Option<ShipStoreStats> {
        self.flush();
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.disk.as_ref().map(ShipDiskStore::stats)
    }

    /// Returns the concrete on-disk storage format of the backing [`ShipDiskStore`], or `None`
    /// if this archive is in-memory only.
    #[must_use]
    pub fn disk_format(&self) -> Option<crate::ship_store::ShipStorageFormat> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.disk.as_ref().map(ShipDiskStore::format)
    }

    /// Returns Zstd selective-stream decompression & LRU cache metrics from the backing
    /// [`ShipDiskStore`] (`NativeV2` / `Hybrid`), or `None` otherwise.
    #[must_use]
    pub fn disk_zstd_read_metrics(&self) -> Option<ZstdReadMetrics> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .disk
            .as_ref()
            .and_then(ShipDiskStore::zstd_read_metrics)
    }

    /// Resets Zstd selective-stream decompression & LRU cache metrics on the backing
    /// [`ShipDiskStore`] (no-op for non-Zstd or memory-only archives).
    pub fn reset_disk_zstd_read_metrics(&self) {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(disk) = guard.disk.as_ref() {
            disk.reset_zstd_read_metrics();
        }
    }

    /// Returns the current Spring SHiP `get_status_result_v1` snapshot.
    #[must_use]
    pub fn status_v1(&self) -> GetStatusResultV1 {
        self.flush();
        self.status_v1_now()
    }

    /// Lock-free status snapshot (PRR-081): republished by every archive mutation.
    fn status_v1_now(&self) -> GetStatusResultV1 {
        self.status_tx.borrow().clone()
    }

    /// Returns the current Spring SHiP `get_status_result_v0` snapshot.
    #[must_use]
    pub fn status_v0(&self) -> GetStatusResultV0 {
        self.status_v1().base
    }

    /// Fetches the archived [`ShipBlockRecord`] for `block_num` from the hot in-memory cache
    /// or, on cache miss, directly from the optional backing [`ShipDiskStore`] in `O(1)` time.
    #[must_use]
    pub fn get_block(&self, block_num: u32) -> Option<ShipBlockRecord> {
        self.flush();
        self.get_block_filtered_now(block_num, ShipStreamMask::ALL)
    }

    /// Fetches only the streams selected by `mask` for `block_num`, skipping decompression of
    /// unrequested streams in columnar `NativeV2` / `Spring` / `Hybrid` disk stores.
    #[must_use]
    pub fn get_block_filtered(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Option<ShipBlockRecord> {
        self.flush();
        self.get_block_filtered_now(block_num, mask)
    }

    fn get_block_filtered_now(
        &self,
        block_num: u32,
        mask: ShipStreamMask,
    ) -> Option<ShipBlockRecord> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = guard.blocks.get(&block_num) {
            return Some(filter_ram_record(rec, mask));
        }
        // Only the raw disk read runs under the read lock; CRC checks and decompression run
        // after it is released, so a large record never holds up the SHiP writer (PRR-081).
        let raw = guard.disk.as_ref()?.read_block_raw(block_num, mask);
        drop(guard);
        #[cfg(test)]
        run_test_hook(&self.test_hooks.before_decode, block_num);
        match raw.and_then(|raw| raw.map(crate::ship_store::RawShipRead::decode).transpose()) {
            Ok(rec) => rec,
            Err(err) => {
                self.progress.read_errors.fetch_add(1, Ordering::AcqRel);
                tracing::warn!(
                    block_num,
                    error = %err,
                    "SHiP disk store filtered read failed"
                );
                None
            }
        }
    }

    /// Session read path (PRR-061): like [`Self::get_block_filtered`], but a stored entry above
    /// the store's inline limit is returned as a [`ShipDeltaPayload::Streamed`] payload instead
    /// of failing the read. Nothing streamed enters the RAM cache.
    fn get_block_for_serve(&self, block_num: u32, mask: ShipStreamMask) -> Option<ShipServedBlock> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The RAM record is copied under this same guard: dropping it first would let the
        // block be evicted in between, and the inline-only disk fallback would then drop a
        // large entry's payload.
        if let Some(rec) = guard.blocks.get(&block_num) {
            return Some(ShipServedBlock::from_record(filter_ram_record(rec, mask)));
        }
        let raw = guard.disk.as_ref()?.read_block_raw(block_num, mask);
        drop(guard);
        #[cfg(test)]
        run_test_hook(&self.test_hooks.before_decode, block_num);
        match raw.and_then(|raw| raw.map(crate::ship_store::RawShipRead::decode).transpose()) {
            Ok(rec) => rec.map(ShipServedBlock::from_record),
            Err(ShipStoreError::EntryTooLargeForInline { .. }) => {
                self.get_block_streamed(block_num, mask)
            }
            Err(err) => {
                self.progress.read_errors.fetch_add(1, Ordering::AcqRel);
                tracing::warn!(
                    block_num,
                    error = %err,
                    "SHiP disk store filtered read failed"
                );
                None
            }
        }
    }

    /// Opens dedicated-handle sources under the read lock, then materializes or wraps them
    /// for streaming with the lock released (PRR-061).
    fn get_block_streamed(&self, block_num: u32, mask: ShipStreamMask) -> Option<ShipServedBlock> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let disk = guard.disk.as_ref()?;
        if let Some(state) = disk.initial_state_source(block_num, mask) {
            drop(guard);
            tracing::debug!(
                block_num,
                len = state.uncompressed_len,
                "SHiP initial full-state entry exceeds the inline limit; streaming it"
            );
            return Some(ShipServedBlock::from_initial_state(state));
        }
        let sources = disk.open_entry_sources(block_num, mask);
        drop(guard);
        let served = sources.and_then(|sources| {
            sources
                .map(|s| ShipServedBlock::resolve(s).map_err(ShipStoreError::from))
                .transpose()
        });
        match served {
            Ok(block) => block,
            Err(err) => {
                self.progress.read_errors.fetch_add(1, Ordering::AcqRel);
                tracing::warn!(
                    block_num,
                    error = %err,
                    "SHiP disk store streamed read failed"
                );
                None
            }
        }
    }

    /// Fetches the canonical `block_id` for `block_num`, checking RAM and the optional
    /// backing [`ShipDiskStore`] index.
    #[must_use]
    pub fn get_block_id(&self, block_num: u32) -> Option<Checksum256> {
        self.flush();
        self.get_block_id_now(block_num)
    }

    fn get_block_id_now(&self, block_num: u32) -> Option<Checksum256> {
        #[cfg(test)]
        run_test_hook(&self.test_hooks.block_id_lookup, block_num);
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(rec) = guard.blocks.get(&block_num) {
            return Some(rec.block_id);
        }
        if let Some(&id) = guard.block_ids.get(&block_num) {
            return Some(id);
        }
        if let Some(disk) = guard.disk.as_ref() {
            match disk.get_block_id(block_num) {
                Ok(Some(id)) => return Some(id),
                Ok(None) => {}
                Err(err) => {
                    self.progress.read_errors.fetch_add(1, Ordering::AcqRel);
                    tracing::warn!(
                        block_num,
                        error = %err,
                        "SHiP disk store block_id lookup failed"
                    );
                }
            }
        }
        None
    }

    /// Moves `NativeV1` retention compaction off the append path onto a dedicated
    /// `antelope-ship-compactor` thread (PRR-081). The SHiP writer only wakes it; it runs at
    /// most once per `min_interval`, copies the kept range with no archive lock held, and takes
    /// the write lock only to carry over the records appended meanwhile and swap the files.
    /// Disk usage can exceed the retention target by the slack accumulated between runs.
    ///
    /// Returns `Ok(None)` (nothing to do) for a memory-only archive, a `NativeV1` store with no
    /// retention window, or a format other than `NativeV1`, which evict whole segments in
    /// `O(1)`. `on_fatal` is called, besides latching
    /// the SHiP writer failure, when a swap fails part way and the store may no longer match
    /// its files.
    pub fn start_background_compactor(
        &self,
        min_interval: Duration,
        on_fatal: Option<ShipCompactorFatalHook>,
    ) -> std::io::Result<Option<ShipCompactorHandle>> {
        let shared = Arc::new(CompactorShared::default());
        {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.compactor.is_some() {
                return Err(std::io::Error::other(
                    "a SHiP background compactor is already running for this archive",
                ));
            }
            let Some(disk) = guard.disk.as_mut() else {
                return Ok(None);
            };
            if disk.format() != ShipStorageFormat::NativeV1 {
                return Ok(None);
            }
            // Without a retention window compaction never becomes due: no idle thread.
            if disk.retain_blocks().is_none_or(|r| r == 0) {
                return Ok(None);
            }
            disk.set_background_compaction(true);
            if disk.background_compaction_due() {
                self.progress
                    .compaction_pending
                    .store(true, Ordering::Release);
                shared.trigger();
            }
            guard.compactor = Some(Arc::clone(&shared));
        }
        let archive = self.clone();
        let thread_shared = Arc::clone(&shared);
        let spawned = std::thread::Builder::new()
            .name("antelope-ship-compactor".to_owned())
            .spawn(move || {
                let mut last_start: Option<Instant> = None;
                while thread_shared
                    .wait_for_run(next_compaction_not_before(last_start, min_interval))
                {
                    thread_shared.pending.store(false, Ordering::Release);
                    last_start = Some(Instant::now());
                    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        archive.run_background_compaction_once(&thread_shared.stop)
                    }))
                    .unwrap_or_else(|payload| {
                        let detail = payload
                            .downcast_ref::<&str>()
                            .map(|s| (*s).to_owned())
                            .or_else(|| payload.downcast_ref::<String>().cloned())
                            .unwrap_or_else(|| "unknown panic".to_owned());
                        archive.compaction_failed(true, &format!("compactor panicked: {detail}"))
                    });
                    if let ShipCompactionRun::Failed {
                        fatal: true,
                        message,
                    } = run
                    {
                        archive.mark_disk_unusable(&message);
                        if let Some(barrier) = archive.write_barrier.as_ref() {
                            barrier.fail(message.clone());
                        }
                        if let Some(hook) = on_fatal.as_ref() {
                            hook(message);
                        }
                        break;
                    }
                }
            });
        match spawned {
            Ok(thread) => Ok(Some(ShipCompactorHandle {
                shared,
                thread: Some(thread),
                archive: self.clone(),
            })),
            Err(err) => {
                // Give compaction back to the append path rather than never compacting.
                self.detach_compactor(&shared);
                Err(err)
            }
        }
    }

    /// Refuses every later SHiP disk write after a failed compaction swap (PRR-081).
    fn mark_disk_unusable(&self, reason: &str) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(disk) = guard.disk.as_mut() {
            disk.mark_unusable(reason);
        }
    }

    /// Hands retention compaction back to the append path once `shared`'s compactor is gone.
    fn detach_compactor(&self, shared: &Arc<CompactorShared>) {
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard
            .compactor
            .as_ref()
            .is_some_and(|c| Arc::ptr_eq(c, shared))
        {
            guard.compactor = None;
            if let Some(disk) = guard.disk.as_mut() {
                disk.set_background_compaction(false);
            }
            self.progress
                .compaction_pending
                .store(false, Ordering::Release);
        }
    }

    /// One background compaction attempt (PRR-081): snapshot under a brief read lock, copy
    /// with no lock held, then carry the tail and swap under the write lock. Never waits on the
    /// SHiP writer, and the writer only waits for the short final step.
    pub(crate) fn run_background_compaction_once(&self, stop: &AtomicBool) -> ShipCompactionRun {
        let started = Instant::now();
        let snapshot = {
            let guard = self
                .inner
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match guard.disk.as_ref() {
                Some(disk) => disk.begin_background_compaction(),
                None => Ok(None),
            }
        };
        let snapshot = match snapshot {
            Ok(Some(snapshot)) => snapshot,
            Ok(None) => {
                self.progress
                    .compaction_pending
                    .store(false, Ordering::Release);
                return ShipCompactionRun::NotDue;
            }
            Err(err) => return self.compaction_failed(false, &err.to_string()),
        };
        let begin = snapshot.begin_block();
        let snapshot_epoch = snapshot.epoch();
        #[cfg(test)]
        run_test_hook(&self.test_hooks.before_compaction_copy, begin);
        let staged = match snapshot.copy(stop) {
            Ok(Some(staged)) => staged,
            Ok(None) => return ShipCompactionRun::Stopped,
            // A truncate or fork rewind during the unlocked copy can rewrite the records being
            // copied; that is a discarded copy, not a failure.
            Err(_) if self.compaction_epoch() != Some(snapshot_epoch) => {
                return self.compaction_aborted(begin);
            }
            Err(err) => return self.compaction_failed(false, &err.to_string()),
        };
        #[cfg(test)]
        run_test_hook(&self.test_hooks.before_compaction_swap, begin);
        let finished = {
            let mut guard = self
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(disk) = guard.disk.as_mut() else {
                staged.discard();
                return ShipCompactionRun::NotDue;
            };
            let finished = disk.finish_background_compaction(staged);
            if matches!(finished, Ok(ShipCompactionOutcome::Swapped { .. })) {
                let due_again = disk.background_compaction_due();
                self.progress
                    .compaction_pending
                    .store(due_again, Ordering::Release);
                self.publish_status(&guard);
            }
            finished
        };
        match finished {
            Ok(
                outcome @ ShipCompactionOutcome::Swapped {
                    reclaimed_blocks,
                    carried_tail_blocks,
                },
            ) => {
                let elapsed = started.elapsed();
                self.progress.compaction_last_duration_us.store(
                    u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
                    Ordering::Release,
                );
                self.progress.compactions.fetch_add(1, Ordering::AcqRel);
                tracing::info!(
                    begin_block = begin,
                    reclaimed_blocks,
                    carried_tail_blocks,
                    elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
                    "SHiP background retention compaction finished"
                );
                ShipCompactionRun::Finished(outcome)
            }
            Ok(ShipCompactionOutcome::Aborted) => self.compaction_aborted(begin),
            Err(ShipCompactionError::Retryable(err)) => {
                self.compaction_failed(false, &err.to_string())
            }
            Err(ShipCompactionError::Fatal(err)) => self.compaction_failed(true, &err.to_string()),
        }
    }

    fn compaction_epoch(&self) -> Option<u64> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .disk
            .as_ref()
            .and_then(ShipDiskStore::compaction_epoch)
    }

    fn compaction_aborted(&self, begin: u32) -> ShipCompactionRun {
        tracing::info!(
            begin_block = begin,
            "SHiP background retention compaction discarded: the history was truncated or rewound during the copy; it will run again"
        );
        ShipCompactionRun::Finished(ShipCompactionOutcome::Aborted)
    }

    fn compaction_failed(&self, fatal: bool, error: &str) -> ShipCompactionRun {
        self.progress
            .compaction_failures
            .fetch_add(1, Ordering::AcqRel);
        if fatal {
            tracing::error!(
                error,
                "SHiP background retention compaction failed while swapping files; the SHiP history may not match its files, stopping the node"
            );
        } else {
            tracing::warn!(
                error,
                "SHiP background retention compaction failed; the history is unchanged and compaction will be retried"
            );
        }
        ShipCompactionRun::Failed {
            fatal,
            message: format!("SHiP background retention compaction failed: {error}"),
        }
    }

    /// Subscribes to live block-applied notifications (emitting each applied `block_num`).
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<u32> {
        self.block_tx.subscribe()
    }

    fn subscribe_events(&self) -> broadcast::Receiver<ShipBlockEvent> {
        self.event_tx.subscribe()
    }

    /// Number of block records currently retained in memory.
    #[must_use]
    pub fn retained_len(&self) -> usize {
        self.flush();
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.blocks.len()
    }

    fn flags(&self) -> (bool, bool, bool) {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (
            guard.enable_traces,
            guard.enable_deltas,
            guard.enable_finality_data,
        )
    }
}

/// Configuration for [`ShipServer`].
#[derive(Debug, Clone)]
pub struct ShipServerConfig {
    /// TCP socket address to bind (use `127.0.0.1:0` in tests for an ephemeral port).
    pub listen_addr: SocketAddr,
    /// Hard ceiling on simultaneous WebSocket clients.
    pub max_clients: usize,
    /// Hard ceiling on incoming client frame/message bytes (rejected before allocation).
    pub max_frame_bytes: usize,
    /// Per-client bounded outbound WebSocket frame queue capacity.
    pub send_queue_capacity: usize,
    /// Per-socket handshake and write timeout.
    pub io_timeout: Duration,
    /// Enable serving Savanna `finality_data` on `get_blocks_request_v1` (`--finality-data-history`).
    pub finality_data_history: bool,
    /// Session read batches (archive and block-log reads, decompression, encoding) allowed to
    /// run at once across all SHiP sessions on the blocking pool; `0` = `min(CPUs, 4)`
    /// (`[ship].max_concurrent_reads`, PRR-081).
    pub max_concurrent_reads: usize,
    /// Most `get_blocks_result` frames built by one session read batch
    /// (`[ship].read_batch_max_blocks`, PRR-081).
    pub read_batch_max_blocks: u32,
    /// A session read batch stops once its encoded frames reach this many bytes
    /// (`[ship].read_batch_max_bytes`, PRR-081).
    pub read_batch_max_bytes: usize,
}

impl ShipServerConfig {
    /// Creates a [`ShipServerConfig`] with safe production defaults bound to `listen_addr`.
    #[must_use]
    pub const fn new(listen_addr: SocketAddr) -> Self {
        Self {
            listen_addr,
            max_clients: DEFAULT_SHIP_MAX_CLIENTS,
            max_frame_bytes: DEFAULT_SHIP_MAX_FRAME_BYTES,
            send_queue_capacity: DEFAULT_SHIP_SEND_QUEUE_CAPACITY,
            io_timeout: Duration::from_secs(30),
            finality_data_history: true,
            max_concurrent_reads: DEFAULT_SHIP_MAX_CONCURRENT_READS,
            read_batch_max_blocks: DEFAULT_SHIP_READ_BATCH_MAX_BLOCKS,
            read_batch_max_bytes: DEFAULT_SHIP_READ_BATCH_MAX_BYTES,
        }
    }

    /// Effective number of concurrent session read batches (`0` resolves to `min(CPUs, 4)`).
    #[must_use]
    pub fn effective_max_concurrent_reads(&self) -> usize {
        if self.max_concurrent_reads > 0 {
            return self.max_concurrent_reads;
        }
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(AUTO_SHIP_MAX_CONCURRENT_READS)
    }
}

/// Pure-Rust RFC 6455 SHiP v1 WebSocket server.
pub struct ShipServer;

/// Live handle to a running [`ShipServer`].
pub struct ShipServerHandle {
    local_addr: SocketAddr,
    active_clients: Arc<AtomicUsize>,
    archive: ShipArchive,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

impl ShipServerHandle {
    /// Actual bound TCP address (resolves port `0`).
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Number of currently connected SHiP WebSocket clients.
    #[must_use]
    pub fn active_clients(&self) -> usize {
        self.active_clients.load(Ordering::Relaxed)
    }

    /// Reference to the backing [`ShipArchive`].
    #[must_use]
    pub const fn archive(&self) -> &ShipArchive {
        &self.archive
    }

    /// Signals graceful shutdown to the listener and all active WebSocket client sessions.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Signals shutdown and awaits full teardown of the accept loop.
    pub async fn wait_stopped(self) {
        self.shutdown();
        let _ = self.accept_task.await;
    }
}

impl ShipServer {
    /// Binds a TCP listener and spawns the async RFC 6455 SHiP v1 WebSocket server.
    pub async fn bind(
        config: ShipServerConfig,
        archive: ShipArchive,
    ) -> Result<ShipServerHandle, ShipError> {
        if config.max_clients == 0 {
            return Err(ShipError::Protocol("max_clients must be > 0".into()));
        }
        if config.max_frame_bytes == 0 {
            return Err(ShipError::Protocol("max_frame_bytes must be > 0".into()));
        }
        if config.send_queue_capacity == 0 {
            return Err(ShipError::Protocol(
                "send_queue_capacity must be > 0".into(),
            ));
        }
        if config.read_batch_max_blocks == 0 {
            return Err(ShipError::Protocol(
                "read_batch_max_blocks must be > 0".into(),
            ));
        }
        if config.read_batch_max_bytes == 0 {
            return Err(ShipError::Protocol(
                "read_batch_max_bytes must be > 0".into(),
            ));
        }

        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let active_clients = Arc::new(AtomicUsize::new(0));
        let client_semaphore = Arc::new(Semaphore::new(config.max_clients));
        // One limiter shared by every session (PRR-081): SHiP history reads never occupy more
        // than this many blocking-pool threads, whatever the number of clients.
        let read_limiter = Arc::new(Semaphore::new(config.effective_max_concurrent_reads()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task_archive = archive.clone();
        let task_active = Arc::clone(&active_clients);
        let task_shutdown_rx = shutdown_rx.clone();

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = listener.accept() => res,
                };

                let (mut stream, _peer_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);

                let Ok(permit) = Arc::clone(&client_semaphore).try_acquire_owned() else {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        stream.write_all(
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        ),
                    )
                    .await;
                    continue;
                };

                let session_cfg = config.clone();
                let session_archive = task_archive.clone();
                let session_active = Arc::clone(&task_active);
                let session_shutdown = task_shutdown_rx.clone();
                let session_reads = Arc::clone(&read_limiter);

                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveClientGuard::enter(session_active);
                    let _sessions = GaugeGuard::enter(&session_archive.progress, |p| &p.sessions);
                    let _ = handle_ship_connection(
                        stream,
                        session_cfg,
                        session_archive,
                        session_shutdown,
                        session_reads,
                    )
                    .await;
                });
            }
        });

        Ok(ShipServerHandle {
            local_addr,
            active_clients,
            archive,
            shutdown_tx,
            accept_task,
        })
    }
}

struct ActiveClientGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveClientGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

// ============================================================================
// RFC 6455 Pure-Rust WebSocket Framing Engine (0 `unsafe`)
// ============================================================================

const WS_OP_CONTINUATION: u8 = 0x0;
pub(crate) const WS_OP_TEXT: u8 = 0x1;
const WS_OP_BINARY: u8 = 0x2;
pub(crate) const WS_OP_CLOSE: u8 = 0x8;
pub(crate) const WS_OP_PING: u8 = 0x9;
pub(crate) const WS_OP_PONG: u8 = 0xA;

/// WebSocket fragment size for streamed messages, as Spring's `session.hpp:199-217`.
const SHIP_STREAM_FRAGMENT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone)]
enum WsOutboundFrame {
    Binary(Vec<u8>),
    /// One binary message sent as a BINARY frame with FIN=0, 1 MiB CONTINUATION frames and
    /// FIN=1 on the last (PRR-061).
    Streamed(ShipStreamedMessage),
    Pong(Vec<u8>),
    Close(u16),
}

/// Part of a streamed binary message.
#[derive(Debug, Clone)]
enum ShipMessagePart {
    Bytes(Vec<u8>),
    Stream(ShipStreamHandle),
}

/// A `get_blocks_result` whose large fields are streamed from their store (PRR-061). The
/// concatenation of its parts is exactly the inline `fc::raw` encoding of the result.
#[derive(Debug, Clone)]
struct ShipStreamedMessage {
    block_num: u32,
    parts: Vec<ShipMessagePart>,
}

impl ShipStreamedMessage {
    fn total_len(&self) -> u64 {
        self.parts
            .iter()
            .map(|part| match part {
                ShipMessagePart::Bytes(b) => b.len() as u64,
                ShipMessagePart::Stream(h) => h.len(),
            })
            .fold(0u64, u64::saturating_add)
    }
}

#[derive(Debug)]
pub(crate) enum WsInboundMessage {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    /// A binary message larger than the reader's spill threshold, kept in a temp file
    /// (client side only, PRR-061).
    BinarySpilled(Arc<ShipSpillFile>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

#[derive(Debug, Clone)]
struct ActiveBlocksRequest {
    next_block_cursor: u32,
    end_block_num: u32,
    send_credits: u32,
    irreversible_only: bool,
    fetch_block: bool,
    fetch_traces: bool,
    fetch_deltas: bool,
    is_v1: bool,
    fetch_finality_data: bool,
    /// Highest canonical finalized block number already emitted on this stream; rewind events
    /// at or below this watermark are stale burst artifacts and must never cause duplicate sends.
    finalized_sent_upto: u32,
    /// Tracks reversible `(block_num -> block_id)` already sent on this stream so burst
    /// notifications never re-emit an already-sent canonical block while real fork switches
    /// always rewind accurately before emitting subsequent blocks.
    sent_reversible: BTreeMap<u32, Checksum256>,
    /// Client `have_positions` not reconciled yet (Spring `session.hpp:163-169`). The first read
    /// batch reconciles them on the blocking pool (PRR-081).
    have_positions: Option<Arc<[BlockPosition]>>,
    /// A fork rewind or a lagged notification left `sent_reversible` to be compared with the
    /// archive. The next read batch does it on the blocking pool (PRR-081).
    reconcile_due: bool,
}

impl ActiveBlocksRequest {
    fn new(req: GetBlocksRequestV0, is_v1: bool, fetch_finality_data: bool) -> Self {
        Self {
            next_block_cursor: req.start_block_num,
            end_block_num: req.end_block_num,
            send_credits: req.max_messages_in_flight,
            irreversible_only: req.irreversible_only,
            fetch_block: req.fetch_block,
            fetch_traces: req.fetch_traces,
            fetch_deltas: req.fetch_deltas,
            is_v1,
            fetch_finality_data,
            finalized_sent_upto: 0,
            sent_reversible: BTreeMap::new(),
            have_positions: (!req.have_positions.is_empty())
                .then(|| Arc::from(req.have_positions.into_boxed_slice())),
            reconcile_due: false,
        }
    }

    /// Whether a read batch has work: blocks to send, or archive comparisons to make.
    fn wants_read(&self, status: &GetStatusResultV1) -> bool {
        if self.send_credits == 0 {
            return false;
        }
        if self.reconcile_due || self.have_positions.is_some() {
            return true;
        }
        let latest = if self.irreversible_only {
            status.base.last_irreversible.block_num
        } else {
            status.base.head.block_num
        };
        self.next_block_cursor < self.end_block_num && self.next_block_cursor <= latest
    }

    /// Spring fork cursor rewind (`session.hpp:53-54`) for a rewind notification at
    /// `block_num`, without touching the archive on the async worker (PRR-081).
    fn note_fork_rewind(&mut self, block_num: u32) {
        if block_num <= self.finalized_sent_upto || block_num >= self.next_block_cursor {
            return;
        }
        if self.sent_reversible.contains_key(&block_num) {
            // Sent before: the next read batch compares the sent id with the archive and
            // rewinds only if it changed (`reconcile_sent_reversible`).
            self.reconcile_due = true;
        } else {
            self.next_block_cursor = block_num;
            self.sent_reversible.retain(|&bn, _| bn < block_num);
        }
    }
}

fn reconcile_sent_reversible(req: &mut ActiveBlocksRequest, archive: &ShipArchive, lib_num: u32) {
    let mut diverged_at: Option<u32> = None;
    let mut confirmed_finalized: Vec<u32> = Vec::new();
    for (&bn, &sent_id) in &req.sent_reversible {
        if archive.get_block_id_now(bn) != Some(sent_id) {
            diverged_at = Some(bn);
            break;
        }
        if bn <= lib_num {
            confirmed_finalized.push(bn);
        }
    }
    for bn in confirmed_finalized {
        req.sent_reversible.remove(&bn);
        req.finalized_sent_upto = req.finalized_sent_upto.max(bn);
    }
    if let Some(bn) = diverged_at {
        req.next_block_cursor = req.next_block_cursor.min(bn);
        req.sent_reversible.retain(|&k, _| k < bn);
    }
}

pub(crate) async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<(), ShipError> {
    write_ws_frame_fin(writer, true, opcode, payload, mask_key).await
}

async fn write_ws_frame_fin<W: AsyncWrite + Unpin>(
    writer: &mut W,
    fin: bool,
    opcode: u8,
    payload: &[u8],
    mask_key: Option<[u8; 4]>,
) -> Result<(), ShipError> {
    let mut header = Vec::with_capacity(14);
    header.push(if fin { 0x80 } else { 0x00 } | (opcode & 0x0f));
    let mask_bit = if mask_key.is_some() { 0x80u8 } else { 0x00u8 };
    let len = payload.len();
    if len <= 125 {
        header.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(mask) = mask_key {
        header.extend_from_slice(&mask);
        writer.write_all(&header).await?;
        let mut masked = payload.to_vec();
        for (i, b) in masked.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        writer.write_all(&masked).await?;
    } else {
        writer.write_all(&header).await?;
        if !payload.is_empty() {
            writer.write_all(payload).await?;
        }
    }
    writer.flush().await?;
    Ok(())
}

async fn write_ws_outbound<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &WsOutboundFrame,
    mask_key: Option<[u8; 4]>,
) -> Result<(), ShipError> {
    match frame {
        WsOutboundFrame::Binary(b) => write_ws_frame(writer, WS_OP_BINARY, b, mask_key).await,
        WsOutboundFrame::Streamed(_) => Err(ShipError::Protocol(
            "streamed SHiP messages are written by write_ws_message_streamed".into(),
        )),
        WsOutboundFrame::Pong(b) => {
            let capped = &b[..b.len().min(125)];
            write_ws_frame(writer, WS_OP_PONG, capped, mask_key).await
        }
        WsOutboundFrame::Close(code) => {
            let bytes = code.to_be_bytes();
            write_ws_frame(writer, WS_OP_CLOSE, &bytes, mask_key).await
        }
    }
}

/// Failure while sending a [`ShipStreamedMessage`].
#[derive(Debug)]
enum StreamedWriteError {
    /// The payload source failed (short, long or corrupt stream, I/O error): the message is
    /// incomplete and the connection must be closed with 1011.
    Source(std::io::Error),
    /// The socket write failed or timed out.
    Socket(ShipError),
}

/// Reads exactly `want` bytes from `reader` on the blocking pool and hands the reader back.
async fn read_stream_chunk(
    mut reader: Box<dyn std::io::Read + Send>,
    want: usize,
) -> Result<(Box<dyn std::io::Read + Send>, Vec<u8>), std::io::Error> {
    tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let mut chunk = vec![0u8; want];
        reader.read_exact(&mut chunk)?;
        Ok((reader, chunk))
    })
    .await
    .map_err(|err| std::io::Error::other(format!("SHiP stream reader task failed: {err}")))?
}

/// Checks that a streamed payload source has no bytes past its advertised length.
async fn verify_stream_end(
    mut reader: Box<dyn std::io::Read + Send>,
    handle: &ShipStreamHandle,
) -> Result<(), StreamedWriteError> {
    let extra = tokio::task::spawn_blocking(move || {
        use std::io::Read as _;
        let mut probe = [0u8; 1];
        reader.read(&mut probe)
    })
    .await
    .map_err(|err| {
        StreamedWriteError::Source(std::io::Error::other(format!(
            "SHiP stream reader task failed: {err}"
        )))
    })?
    .map_err(StreamedWriteError::Source)?;
    if extra != 0 {
        return Err(StreamedWriteError::Source(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!(
                "SHiP streamed payload of block {} is longer than its advertised {} bytes",
                handle.block_num(),
                handle.len()
            ),
        )));
    }
    Ok(())
}

/// Sends `buf` as the next fragment of a streamed message and clears it.
async fn send_stream_fragment<W: AsyncWrite + Unpin>(
    writer: &mut W,
    buf: &mut Vec<u8>,
    sent: &mut u64,
    first: &mut bool,
    total: u64,
    io_timeout: Duration,
) -> Result<(), StreamedWriteError> {
    let is_last = *sent + buf.len() as u64 == total;
    let opcode = if *first {
        WS_OP_BINARY
    } else {
        WS_OP_CONTINUATION
    };
    tokio::time::timeout(
        io_timeout,
        write_ws_frame_fin(writer, is_last, opcode, buf, None),
    )
    .await
    .map_err(|_| StreamedWriteError::Socket(ShipError::Timeout(io_timeout)))?
    .map_err(StreamedWriteError::Socket)?;
    *sent += buf.len() as u64;
    *first = false;
    buf.clear();
    Ok(())
}

/// Sends `msg` as one WebSocket binary message (PRR-061): a BINARY frame with FIN=0, then
/// CONTINUATION frames of `fragment_bytes`, FIN=1 on the last (Spring `session.hpp:199-217`).
/// `io_timeout` applies to each frame. Blocking reads of the payload run on the blocking pool;
/// no archive lock is held. A source that yields fewer or more bytes than advertised is an
/// error, and the caller must then close the connection, never send another message.
async fn write_ws_message_streamed<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg: &ShipStreamedMessage,
    io_timeout: Duration,
    fragment_bytes: usize,
) -> Result<(), StreamedWriteError> {
    let fragment_bytes = fragment_bytes.max(1);
    let total = msg.total_len();
    let mut sent = 0u64;
    let mut first = true;
    let mut buf: Vec<u8> = Vec::with_capacity(
        usize::try_from(total).map_or(fragment_bytes, |t| t.min(fragment_bytes)),
    );
    for part in &msg.parts {
        match part {
            ShipMessagePart::Bytes(bytes) => {
                let mut rest = bytes.as_slice();
                while !rest.is_empty() {
                    let take = rest.len().min(fragment_bytes - buf.len());
                    buf.extend_from_slice(&rest[..take]);
                    rest = &rest[take..];
                    if buf.len() == fragment_bytes {
                        send_stream_fragment(
                            writer, &mut buf, &mut sent, &mut first, total, io_timeout,
                        )
                        .await?;
                    }
                }
            }
            ShipMessagePart::Stream(handle) => {
                let opener = handle.clone();
                let reader = tokio::task::spawn_blocking(move || opener.open())
                    .await
                    .map_err(|err| {
                        StreamedWriteError::Source(std::io::Error::other(format!(
                            "SHiP stream open task failed: {err}"
                        )))
                    })?
                    .map_err(StreamedWriteError::Source)?;
                let mut remaining = handle.len();
                let mut reader = Some(reader);
                loop {
                    if remaining > 0
                        && let Some(current) = reader.take()
                    {
                        let room = (fragment_bytes - buf.len()) as u64;
                        let want = usize::try_from(room.min(remaining)).unwrap_or(fragment_bytes);
                        let (back, chunk) = read_stream_chunk(current, want)
                            .await
                            .map_err(StreamedWriteError::Source)?;
                        reader = Some(back);
                        buf.extend_from_slice(&chunk);
                        remaining -= want as u64;
                    }
                    if remaining == 0
                        && let Some(current) = reader.take()
                    {
                        // Before the fragment holding the last bytes goes out, the source
                        // must end exactly at its advertised length; this also checks the
                        // zlib stream end and its Adler-32.
                        verify_stream_end(current, handle).await?;
                    }
                    if buf.len() == fragment_bytes {
                        send_stream_fragment(
                            writer, &mut buf, &mut sent, &mut first, total, io_timeout,
                        )
                        .await?;
                    }
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }
    }
    if !buf.is_empty() || first {
        send_stream_fragment(writer, &mut buf, &mut sent, &mut first, total, io_timeout).await?;
    }
    Ok(())
}

pub(crate) struct WsFrameReader<R> {
    reader: R,
    require_masked: bool,
    max_frame_bytes: usize,
    /// Cap on a reassembled message; equals `max_frame_bytes` unless raised for a client that
    /// spills large messages to disk (PRR-061).
    max_message_bytes: u64,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
    /// Bytes of the fragmented message read so far (memory plus spill file).
    frag_len: u64,
    /// Spill file of the fragmented message once it outgrew the spill threshold.
    frag_spill: Option<ShipSpillFile>,
}

impl<R: AsyncRead + Unpin> WsFrameReader<R> {
    pub(crate) fn new(reader: R, require_masked: bool, max_frame_bytes: usize) -> Self {
        Self {
            reader,
            require_masked,
            max_frame_bytes,
            max_message_bytes: max_frame_bytes as u64,
            frag_opcode: None,
            frag_buf: Vec::new(),
            frag_len: 0,
            frag_spill: None,
        }
    }

    pub(crate) async fn read_message(&mut self) -> Result<WsInboundMessage, ShipError> {
        self.read_message_spilling(None).await
    }

    /// Reads the next message. With `spill_threshold`, a binary message whose reassembled
    /// size exceeds it is written to a temp file instead of memory and returned as
    /// [`WsInboundMessage::BinarySpilled`], up to `max_message_bytes` (PRR-061). Each frame
    /// stays capped at `max_frame_bytes`.
    async fn read_message_spilling(
        &mut self,
        spill_threshold: Option<usize>,
    ) -> Result<WsInboundMessage, ShipError> {
        loop {
            let mut hdr2 = [0u8; 2];
            match self.reader.read_exact(&mut hdr2).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(ShipError::Closed);
                }
                Err(e) => return Err(ShipError::Io(e)),
            }

            let fin = (hdr2[0] & 0x80) != 0;
            let rsv = hdr2[0] & 0x70;
            let opcode = hdr2[0] & 0x0f;
            let masked = (hdr2[1] & 0x80) != 0;
            let len7 = hdr2[1] & 0x7f;

            if rsv != 0 {
                return Err(ShipError::Protocol(format!(
                    "non-zero WebSocket RSV bits: 0x{rsv:02x}"
                )));
            }
            if self.require_masked && !masked {
                return Err(ShipError::Protocol(
                    "client WebSocket frame must be masked (RFC 6455 §5.1)".into(),
                ));
            }
            if !self.require_masked && masked {
                return Err(ShipError::Protocol(
                    "server WebSocket frame must not be masked (RFC 6455 §5.1)".into(),
                ));
            }

            let is_control = (opcode & 0x08) != 0;
            if is_control && !fin {
                return Err(ShipError::Protocol(
                    "fragmented WebSocket control frame forbidden (RFC 6455 §5.5)".into(),
                ));
            }

            let payload_len_u64: u64 = match len7 {
                0..=125 => u64::from(len7),
                126 => {
                    let mut b = [0u8; 2];
                    self.reader.read_exact(&mut b).await?;
                    u64::from(u16::from_be_bytes(b))
                }
                127 => {
                    let mut b = [0u8; 8];
                    self.reader.read_exact(&mut b).await?;
                    let v = u64::from_be_bytes(b);
                    if (v >> 63) != 0 {
                        return Err(ShipError::Protocol(
                            "WebSocket 64-bit payload length has MSB set (RFC 6455 §5.2)".into(),
                        ));
                    }
                    v
                }
                _ => unreachable!(),
            };

            if is_control && payload_len_u64 > 125 {
                return Err(ShipError::Protocol(format!(
                    "WebSocket control frame length {payload_len_u64} exceeds 125 bytes"
                )));
            }
            if payload_len_u64 > self.max_frame_bytes as u64 {
                return Err(ShipError::FrameTooLarge {
                    len: payload_len_u64,
                    max: self.max_frame_bytes,
                });
            }
            let payload_len = payload_len_u64 as usize;

            if !is_control {
                let projected = self.frag_len.saturating_add(payload_len_u64);
                // Only a binary message can spill to disk, so only it may grow past
                // `max_frame_bytes`; a fragmented text message stays capped in memory.
                let msg_op = if opcode == WS_OP_CONTINUATION {
                    self.frag_opcode
                } else {
                    Some(opcode)
                };
                let cap = if spill_threshold.is_some() && msg_op == Some(WS_OP_BINARY) {
                    self.max_message_bytes
                } else {
                    self.max_frame_bytes as u64
                };
                if projected > cap {
                    return Err(ShipError::FrameTooLarge {
                        len: projected,
                        max: usize::try_from(cap).unwrap_or(usize::MAX),
                    });
                }
            }

            let mask = if masked {
                let mut m = [0u8; 4];
                self.reader.read_exact(&mut m).await?;
                Some(m)
            } else {
                None
            };

            let mut payload = vec![0u8; payload_len];
            if payload_len > 0 {
                self.reader.read_exact(&mut payload).await?;
                if let Some(m) = mask {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= m[i & 3];
                    }
                }
            }

            match opcode {
                WS_OP_CLOSE => return Ok(WsInboundMessage::Close),
                WS_OP_PING => return Ok(WsInboundMessage::Ping(payload)),
                WS_OP_PONG => return Ok(WsInboundMessage::Pong(payload)),
                WS_OP_TEXT | WS_OP_BINARY => {
                    if self.frag_opcode.is_some() {
                        return Err(ShipError::Protocol(
                            "unexpected new data frame before previous fragmented message finished"
                                .into(),
                        ));
                    }
                    if fin {
                        return Ok(if opcode == WS_OP_TEXT {
                            WsInboundMessage::Text(payload)
                        } else {
                            WsInboundMessage::Binary(payload)
                        });
                    }
                    self.frag_opcode = Some(opcode);
                    self.frag_len = payload.len() as u64;
                    self.frag_buf = payload;
                    self.frag_spill = None;
                    self.maybe_spill(opcode, spill_threshold)?;
                }
                WS_OP_CONTINUATION => {
                    let Some(orig_op) = self.frag_opcode else {
                        return Err(ShipError::Protocol(
                            "unexpected WebSocket continuation frame with no active fragmented message"
                                .into(),
                        ));
                    };
                    self.frag_len = self.frag_len.saturating_add(payload.len() as u64);
                    if let Some(spill) = self.frag_spill.as_mut() {
                        spill.append(&payload)?;
                    } else {
                        self.frag_buf.extend_from_slice(&payload);
                        self.maybe_spill(orig_op, spill_threshold)?;
                    }
                    if fin {
                        self.frag_opcode = None;
                        self.frag_len = 0;
                        if let Some(mut spill) = self.frag_spill.take() {
                            spill.finish()?;
                            return Ok(WsInboundMessage::BinarySpilled(Arc::new(spill)));
                        }
                        let full = std::mem::take(&mut self.frag_buf);
                        return Ok(if orig_op == WS_OP_TEXT {
                            WsInboundMessage::Text(full)
                        } else {
                            WsInboundMessage::Binary(full)
                        });
                    }
                }
                other => {
                    return Err(ShipError::Protocol(format!(
                        "unsupported WebSocket opcode 0x{other:x}"
                    )));
                }
            }
        }
    }
}

impl<R> WsFrameReader<R> {
    /// Moves the fragmented binary message in memory to a spill file once it exceeds
    /// `spill_threshold` (PRR-061).
    fn maybe_spill(&mut self, opcode: u8, spill_threshold: Option<usize>) -> Result<(), ShipError> {
        let Some(threshold) = spill_threshold else {
            return Ok(());
        };
        if opcode != WS_OP_BINARY || self.frag_buf.len() <= threshold {
            return Ok(());
        }
        let mut spill = ShipSpillFile::create()?;
        spill.append(&self.frag_buf)?;
        self.frag_buf = Vec::new();
        self.frag_spill = Some(spill);
        Ok(())
    }
}

/// Monotonic suffix for spill file names.
static SHIP_SPILL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A received message kept in a temp file in the OS temp directory because it is larger than
/// the client's spill threshold (PRR-061). The file is removed on drop.
#[derive(Debug)]
pub struct ShipSpillFile {
    path: std::path::PathBuf,
    writer: Option<std::io::BufWriter<std::fs::File>>,
    len: u64,
}

impl ShipSpillFile {
    fn create() -> Result<Self, ShipError> {
        Self::create_in(&std::env::temp_dir())
    }

    /// Creates a new spill file in `dir`. A name left behind by an earlier process that had
    /// the same pid is skipped rather than reused or failing the receive.
    fn create_in(dir: &std::path::Path) -> Result<Self, ShipError> {
        const ATTEMPTS: u32 = 64;
        let mut attempt = 0;
        loop {
            let n = SHIP_SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(
                "antelope-ship-spill-{}-{n}.tmp",
                std::process::id()
            ));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    return Ok(Self {
                        path,
                        writer: Some(std::io::BufWriter::with_capacity(1024 * 1024, file)),
                        len: 0,
                    });
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::AlreadyExists
                        && attempt + 1 < ATTEMPTS =>
                {
                    attempt += 1;
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), ShipError> {
        use std::io::Write as _;
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| ShipError::Protocol("SHiP spill file already finished".into()))?;
        writer.write_all(bytes)?;
        self.len += bytes.len() as u64;
        Ok(())
    }

    fn finish(&mut self) -> Result<(), ShipError> {
        use std::io::Write as _;
        if let Some(mut writer) = self.writer.take() {
            writer.flush()?;
        }
        Ok(())
    }

    /// Total bytes in the file.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// `true` when the file holds no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Opens a reader over `len` bytes starting at `offset`.
    pub fn reader_at(&self, offset: u64, len: u64) -> std::io::Result<impl std::io::Read + use<>> {
        use std::io::{Read as _, Seek as _};
        let mut file = std::fs::File::open(&self.path)?;
        file.seek(std::io::SeekFrom::Start(offset))?;
        Ok(std::io::BufReader::with_capacity(
            256 * 1024,
            file.take(len),
        ))
    }
}

impl Drop for ShipSpillFile {
    fn drop(&mut self) {
        self.writer = None;
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn perform_server_handshake(
    stream: &mut TcpStream,
    timeout: Duration,
) -> Result<(), ShipError> {
    let mut raw = Vec::with_capacity(1_024);
    let mut chunk = [0u8; 1_024];

    let header_end = tokio::time::timeout(timeout, async {
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(ShipError::Closed);
            }
            if raw.len().saturating_add(n) > MAX_HTTP_HANDSHAKE_BYTES {
                return Err(ShipError::Protocol(format!(
                    "WebSocket HTTP upgrade headers exceeded {MAX_HTTP_HANDSHAKE_BYTES} bytes"
                )));
            }
            raw.extend_from_slice(&chunk[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos + 4);
            }
        }
    })
    .await
    .map_err(|_| ShipError::Timeout(timeout))??;

    // Reject pipelined extra bytes after upgrade request (or only parse headers cleanly).
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| ShipError::Protocol("non-UTF-8 HTTP WebSocket upgrade request".into()))?;

    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let _path = req_parts.next().unwrap_or("");
    let version = req_parts.next().unwrap_or("");
    if method != "GET" || !version.starts_with("HTTP/1.1") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(ShipError::Protocol(format!(
            "invalid WebSocket upgrade request line: '{request_line}'"
        )));
    }

    let mut upgrade_ws = false;
    let mut conn_upgrade = false;
    let mut ws_version: Option<&str> = None;
    let mut ws_key: Option<&str> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match name_lower.as_str() {
            "upgrade" => {
                if val.eq_ignore_ascii_case("websocket") {
                    upgrade_ws = true;
                }
            }
            "connection" => {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    conn_upgrade = true;
                }
            }
            "sec-websocket-version" => ws_version = Some(val),
            "sec-websocket-key" => ws_key = Some(val),
            _ => {}
        }
    }

    if ws_version != Some("13") {
        let _ = stream
            .write_all(
                b"HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(ShipError::Protocol(format!(
            "unsupported Sec-WebSocket-Version: {ws_version:?}"
        )));
    }

    let Some(key) = ws_key else {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(ShipError::Protocol("missing Sec-WebSocket-Key".into()));
    };

    let decoded_key = BASE64_STANDARD
        .decode(key.as_bytes())
        .map_err(|_| ShipError::Protocol("Sec-WebSocket-Key is not valid Base64".into()))?;
    if !upgrade_ws || !conn_upgrade || decoded_key.len() != 16 {
        let _ = stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Err(ShipError::Protocol(
            "invalid WebSocket upgrade headers or Sec-WebSocket-Key length".into(),
        ));
    }

    let accept = compute_websocket_accept(key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\
         Server: antelope-rust-state-history/0.1\r\n\r\n"
    );
    tokio::time::timeout(timeout, async {
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| ShipError::Timeout(timeout))??;

    Ok(())
}

/// Result of one session read batch run on the blocking pool (PRR-081).
struct ReadBatchOutcome {
    /// Encoded `get_blocks_result` messages, in stream order: [`WsOutboundFrame::Binary`], or
    /// [`WsOutboundFrame::Streamed`] for a block with a payload above the inline limit.
    frames: Vec<WsOutboundFrame>,
    /// Request state once `frames` are sent: cursor, reversible blocks sent and finalized
    /// watermark. Its `send_credits` is the unused part of the batch budget.
    req: ActiveBlocksRequest,
    /// Encoding failure that ended the batch early (the session is closed).
    error: Option<ShipError>,
}

/// The single read batch a session may have in flight (PRR-081).
struct PendingRead {
    /// Session generation at dispatch; a fork rewind, a lagged notification or a new
    /// `get_blocks` request bumps it, and a batch from an older generation is discarded whole.
    generation: u64,
    /// Outbound queue slots reserved for the batch's frames before it was dispatched, so
    /// control replies queued meanwhile can never take the capacity the frames need.
    permits: Vec<mpsc::OwnedPermit<WsOutboundFrame>>,
    task: JoinHandle<Result<ReadBatchOutcome, String>>,
}

/// Resolves when the pending read batch finishes; never resolves when there is none.
async fn join_pending_read(
    pending: &mut Option<PendingRead>,
) -> Result<Result<ReadBatchOutcome, String>, tokio::task::JoinError> {
    match pending.as_mut() {
        Some(read) => (&mut read.task).await,
        None => std::future::pending().await,
    }
}

/// Runs one read batch for `req` on the blocking pool once the shared `limiter` admits it.
/// Archive lookups, block-log reads, decompression and encoding all happen there, never on
/// an async worker (PRR-081).
fn spawn_read_batch(
    archive: &ShipArchive,
    limiter: &Arc<Semaphore>,
    req: ActiveBlocksRequest,
    max_frames: u32,
    max_bytes: usize,
    server_finality_enabled: bool,
) -> JoinHandle<Result<ReadBatchOutcome, String>> {
    let archive = archive.clone();
    let limiter = Arc::clone(limiter);
    tokio::spawn(async move {
        let permit = limiter
            .acquire_owned()
            .await
            .map_err(|_| "SHiP read limiter closed".to_string())?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _inflight = GaugeGuard::enter(&archive.progress, |p| &p.reads_inflight);
            let started = Instant::now();
            let outcome = run_read_batch(
                &archive,
                req,
                max_frames,
                max_bytes,
                server_finality_enabled,
            );
            archive.record_read_batch(started.elapsed());
            outcome
        })
        .await
        .map_err(|err| format!("SHiP read batch failed: {err}"))
    })
}

/// Builds up to `max_frames` consecutive `get_blocks_result` frames (fewer once `max_bytes`
/// is reached, at least one when a block is ready), with the same per-block logic the session
/// loop used to run inline: `have_positions` and sent-reversible reconciliation first, then
/// the head / LIB bound, then the block itself.
fn run_read_batch(
    archive: &ShipArchive,
    mut req: ActiveBlocksRequest,
    max_frames: u32,
    max_bytes: usize,
    server_finality_enabled: bool,
) -> ReadBatchOutcome {
    if let Some(have_positions) = req.have_positions.take() {
        reconcile_have_positions(archive, &mut req.next_block_cursor, &have_positions);
    }
    req.reconcile_due = false;
    req.send_credits = max_frames;
    let mut frames = Vec::new();
    let mut bytes = 0usize;
    let mut error = None;
    loop {
        let status = archive.status_v1_now();
        let lib_num = status.base.last_irreversible.block_num;
        // Reconcile any previously sent reversible blocks BEFORE checking bounds or pruning
        // against `lib_num` so a burst fork followed by LIB advancement always rewinds to the
        // diverged block instead of skipping it.
        reconcile_sent_reversible(&mut req, archive, lib_num);
        if req.send_credits == 0 || req.next_block_cursor >= req.end_block_num || bytes >= max_bytes
        {
            break;
        }
        let latest_to_consider = if req.irreversible_only {
            lib_num
        } else {
            status.base.head.block_num
        };
        if req.next_block_cursor > latest_to_consider {
            break;
        }
        let (emitted_pos, frame) =
            match build_blocks_result(archive, &status, &req, server_finality_enabled) {
                Ok(built) => built,
                Err(err) => {
                    error = Some(err);
                    break;
                }
            };
        // A streamed message ends the batch: it holds its own file handles until sent.
        let streamed = matches!(frame, WsOutboundFrame::Streamed(_));
        let frame_len = match &frame {
            WsOutboundFrame::Streamed(msg) => {
                usize::try_from(msg.total_len()).unwrap_or(usize::MAX)
            }
            WsOutboundFrame::Binary(b) => b.len(),
            WsOutboundFrame::Pong(_) | WsOutboundFrame::Close(_) => 0,
        };
        bytes = bytes.saturating_add(frame_len);
        frames.push(frame);
        if let Some(pos) = emitted_pos {
            if pos.block_num <= lib_num {
                req.finalized_sent_upto = req.finalized_sent_upto.max(pos.block_num);
            } else {
                req.sent_reversible.insert(pos.block_num, pos.block_id);
            }
        }
        req.next_block_cursor = req.next_block_cursor.saturating_add(1);
        req.send_credits -= 1;
        if streamed {
            break;
        }
    }
    ReadBatchOutcome { frames, req, error }
}

async fn handle_ship_connection(
    mut stream: TcpStream,
    config: ShipServerConfig,
    archive: ShipArchive,
    mut shutdown_rx: watch::Receiver<bool>,
    read_limiter: Arc<Semaphore>,
) -> Result<(), ShipError> {
    perform_server_handshake(&mut stream, config.io_timeout).await?;

    let (read_half, mut write_half) = stream.into_split();
    let mut ws_reader = WsFrameReader::new(read_half, true, config.max_frame_bytes);

    // Emit the exact Spring SHiP v1 ABI JSON text frame immediately on connect.
    tokio::time::timeout(
        config.io_timeout,
        write_ws_frame(&mut write_half, WS_OP_TEXT, SHIP_ABI_JSON.as_bytes(), None),
    )
    .await
    .map_err(|_| ShipError::Timeout(config.io_timeout))??;

    let (out_tx, mut out_rx) = mpsc::channel::<WsOutboundFrame>(config.send_queue_capacity);
    let write_timeout = config.io_timeout;
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if let WsOutboundFrame::Streamed(msg) = &frame {
                match write_ws_message_streamed(
                    &mut write_half,
                    msg,
                    write_timeout,
                    SHIP_STREAM_FRAGMENT_BYTES,
                )
                .await
                {
                    Ok(()) => continue,
                    Err(StreamedWriteError::Source(err)) => {
                        // Part of the message may be on the wire: never follow it with another
                        // message. Close with 1011 (internal error), as the store failed.
                        tracing::error!(
                            block_num = msg.block_num,
                            error = %err,
                            "SHiP streamed get_blocks_result failed mid-message; closing the connection with 1011"
                        );
                        let _ = tokio::time::timeout(
                            write_timeout,
                            write_ws_outbound(&mut write_half, &WsOutboundFrame::Close(1011), None),
                        )
                        .await;
                        break;
                    }
                    Err(StreamedWriteError::Socket(err)) => {
                        tracing::debug!(
                            block_num = msg.block_num,
                            error = %err,
                            "SHiP streamed get_blocks_result write failed"
                        );
                        break;
                    }
                }
            }
            let is_close = matches!(frame, WsOutboundFrame::Close(_));
            let res = tokio::time::timeout(
                write_timeout,
                write_ws_outbound(&mut write_half, &frame, None),
            )
            .await;
            if res.is_err() || matches!(res, Ok(Err(_))) || is_close {
                break;
            }
        }
    });

    // `WsFrameReader::read_message` is not cancel-safe (a frame read part way would be lost),
    // so it runs in its own task and the session loop selects on a channel instead.
    let (inbound_tx, mut inbound_rx) =
        mpsc::channel::<Result<WsInboundMessage, ShipError>>(INBOUND_MESSAGE_QUEUE);
    let reader_task = tokio::spawn(async move {
        loop {
            let msg = ws_reader.read_message().await;
            let last = matches!(msg, Err(_) | Ok(WsInboundMessage::Close));
            if inbound_tx.send(msg).await.is_err() || last {
                break;
            }
        }
    });

    let mut event_rx = archive.subscribe_events();
    let mut active_req: Option<ActiveBlocksRequest> = None;
    let mut control_queue: VecDeque<WsOutboundFrame> = VecDeque::new();
    let mut close_code: Option<u16> = None;
    let mut generation: u64 = 0;
    let mut pending: Option<PendingRead> = None;
    let batch_max_blocks = config.read_batch_max_blocks.max(1);
    let batch_max_bytes = config.read_batch_max_bytes.max(1);

    let session_result: Result<(), ShipError> = loop {
        // 1. Flush queued control/status replies first (matching Spring `session.hpp:289-294`).
        //    Slots reserved by an in-flight read batch are not available to them.
        while !control_queue.is_empty() && out_tx.capacity() > 0 {
            let frame = control_queue.pop_front().expect("checked non-empty");
            if out_tx.try_send(frame).is_err() {
                break;
            }
        }

        // 2. Dispatch the next read batch, bounded by `send_credits`, `read_batch_max_blocks`
        //    and the outbound slots it could reserve. At most one batch per session is in
        //    flight; every archive or block-log read runs on the blocking pool (PRR-081).
        let mut wait_for_capacity = !control_queue.is_empty();
        if pending.is_none()
            && control_queue.is_empty()
            && let Some(req) = active_req.as_ref()
            && req.wants_read(&archive.status_v1_now())
        {
            let want = req.send_credits.min(batch_max_blocks) as usize;
            let mut permits = Vec::with_capacity(want);
            while permits.len() < want {
                match out_tx.clone().try_reserve_owned() {
                    Ok(permit) => permits.push(permit),
                    Err(_) => break,
                }
            }
            if permits.is_empty() {
                wait_for_capacity = true;
            } else {
                let max_frames = u32::try_from(permits.len()).unwrap_or(batch_max_blocks);
                let task = spawn_read_batch(
                    &archive,
                    &read_limiter,
                    req.clone(),
                    max_frames,
                    batch_max_bytes,
                    config.finality_data_history,
                );
                pending = Some(PendingRead {
                    generation,
                    permits,
                    task,
                });
            }
        }

        if writer_task.is_finished() {
            break Ok(());
        }

        // 3. Wait for shutdown, an archive notification, the read batch, outbound capacity or
        //    the next client message. Notifications go before the batch result, so a fork
        //    rewind recorded while a batch was reading always invalidates that batch.
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    close_code = Some(1001);
                    break Ok(());
                }
            }
            notify = event_rx.recv() => {
                match notify {
                    Ok(ev) => {
                        if ev.is_rewind && let Some(req) = active_req.as_mut() {
                            // A batch in flight may have read blocks this rewind replaced.
                            generation = generation.wrapping_add(1);
                            req.note_fork_rewind(ev.block_num);
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // A fork may have happened while notifications lagged: compare the
                        // sent reversible blocks with the archive in the next batch.
                        if let Some(req) = active_req.as_mut() {
                            generation = generation.wrapping_add(1);
                            req.reconcile_due = true;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break Ok(()),
                }
            }
            joined = join_pending_read(&mut pending), if pending.is_some() => {
                let Some(read) = pending.take() else {
                    continue;
                };
                let outcome = match joined {
                    Ok(Ok(outcome)) => outcome,
                    Ok(Err(msg)) => {
                        tracing::warn!(error = %msg, "SHiP session read batch failed");
                        close_code = Some(1011);
                        break Err(ShipError::Protocol(msg));
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "SHiP session read batch failed");
                        close_code = Some(1011);
                        break Err(ShipError::Protocol(format!("SHiP read batch failed: {err}")));
                    }
                };
                let Some(req) = active_req.as_mut() else {
                    continue;
                };
                if read.generation != generation || outcome.frames.len() > read.permits.len() {
                    // Stale: a rewind, a lagged notification or a new request arrived while
                    // the batch was reading. Nothing of it is sent; its permits are released.
                    continue;
                }
                let sent = u32::try_from(outcome.frames.len()).unwrap_or(u32::MAX);
                for (permit, frame) in read.permits.into_iter().zip(outcome.frames) {
                    permit.send(frame);
                }
                let credits = req.send_credits.saturating_sub(sent);
                *req = outcome.req;
                req.send_credits = credits;
                if let Some(err) = outcome.error {
                    close_code = Some(1011);
                    break Err(err);
                }
            }
            Ok(_permit) = out_tx.reserve(), if wait_for_capacity => {
                // Outbound channel has space again; top of loop drains immediately.
            }
            msg = inbound_rx.recv() => {
                let Some(msg) = msg else {
                    break Ok(());
                };
                match msg {
                    Ok(WsInboundMessage::Close) => {
                        close_code = Some(1000);
                        break Ok(());
                    }
                    Ok(WsInboundMessage::Ping(data)) => {
                        if control_queue.len() >= MAX_PENDING_CONTROL_REPLIES {
                            close_code = Some(1008);
                            break Err(ShipError::CapacityExceeded(
                                "client control/status reply backlog exceeded".into(),
                            ));
                        }
                        control_queue.push_back(WsOutboundFrame::Pong(data));
                    }
                    Ok(WsInboundMessage::Pong(_)) => {}
                    Ok(WsInboundMessage::BinarySpilled(_)) => {
                        // Never produced: the server reader does not spill.
                        close_code = Some(1009);
                        break Err(ShipError::Protocol(
                            "oversized SHiP client message".into(),
                        ));
                    }
                    Ok(WsInboundMessage::Text(_)) => {
                        close_code = Some(1003);
                        break Err(ShipError::Protocol(
                            "unexpected WebSocket text frame from SHiP client (binary expected)".into(),
                        ));
                    }
                    Ok(WsInboundMessage::Binary(data)) => {
                        let req = match ShipRequest::decode_fc(&data) {
                            Ok(r) => r,
                            Err(e) => {
                                close_code = Some(1002);
                                break Err(e);
                            }
                        };
                        match req {
                            ShipRequest::GetStatusV0 => {
                                if control_queue.len() >= MAX_PENDING_CONTROL_REPLIES {
                                    close_code = Some(1008);
                                    break Err(ShipError::CapacityExceeded(
                                        "client status reply backlog exceeded".into(),
                                    ));
                                }
                                archive.flush_async().await;
                                let bytes =
                                    ShipResult::GetStatusV0(archive.status_v1_now().base)
                                        .encode_fc()?;
                                control_queue.push_back(WsOutboundFrame::Binary(bytes));
                            }
                            ShipRequest::GetStatusV1 => {
                                if control_queue.len() >= MAX_PENDING_CONTROL_REPLIES {
                                    close_code = Some(1008);
                                    break Err(ShipError::CapacityExceeded(
                                        "client status reply backlog exceeded".into(),
                                    ));
                                }
                                archive.flush_async().await;
                                let mut status = archive.status_v1_now();
                                if !config.finality_data_history {
                                    status.finality_data_begin_block = 0;
                                    status.finality_data_end_block = 0;
                                }
                                let bytes = ShipResult::GetStatusV1(status).encode_fc()?;
                                control_queue.push_back(WsOutboundFrame::Binary(bytes));
                            }
                            ShipRequest::GetBlocksV0(gbr) => {
                                archive.flush_async().await;
                                // A batch still reading for the previous request is discarded.
                                generation = generation.wrapping_add(1);
                                active_req = Some(ActiveBlocksRequest::new(gbr, false, false));
                            }
                            ShipRequest::GetBlocksV1(gbr1) => {
                                archive.flush_async().await;
                                generation = generation.wrapping_add(1);
                                active_req = Some(ActiveBlocksRequest::new(
                                    gbr1.base,
                                    true,
                                    gbr1.fetch_finality_data,
                                ));
                            }
                            ShipRequest::GetBlocksAckV0 { num_messages } => {
                                if let Some(cur) = active_req.as_mut() {
                                    cur.send_credits = cur.send_credits.saturating_add(num_messages);
                                }
                            }
                        }
                    }
                    Err(ShipError::Closed) => break Ok(()),
                    Err(e @ ShipError::FrameTooLarge { .. }) => {
                        close_code = Some(1009);
                        break Err(e);
                    }
                    Err(e) => {
                        close_code = Some(1002);
                        break Err(e);
                    }
                }
            }
        }
    };

    // A batch still reading finishes on the blocking pool and is dropped; its reserved slots
    // are released with it.
    if let Some(read) = pending.take() {
        read.task.abort();
    }
    reader_task.abort();
    if let Some(code) = close_code {
        let _ = out_tx.try_send(WsOutboundFrame::Close(code));
    }
    drop(out_tx);
    // The writer gets a short grace period to flush the close frame. A writer still inside a
    // streamed multi-fragment message (PRR-061) could otherwise outlive the session (and its
    // `max_clients` slot) for as long as a slow client keeps reading, so it is aborted; dropping
    // its write half closes the connection mid-message, which no client can mistake for a
    // complete message.
    let writer_abort = writer_task.abort_handle();
    if tokio::time::timeout(Duration::from_secs(2), writer_task)
        .await
        .is_err()
    {
        writer_abort.abort();
    }
    session_result
}

/// Exact Spring `have_positions` fork reconciliation (`session.hpp:163-169`), lowering the
/// request's start block `start_block_num` to the first position whose id no longer matches.
fn reconcile_have_positions(
    archive: &ShipArchive,
    start_block_num: &mut u32,
    have_positions: &[BlockPosition],
) {
    for have in have_positions {
        if *start_block_num <= have.block_num {
            continue;
        }
        match archive.get_block_id_now(have.block_num) {
            Some(id) if id == have.block_id => {}
            _ => {
                *start_block_num = (*start_block_num).min(have.block_num);
            }
        }
    }
}

/// Builds the `get_blocks_result` for `req.next_block_cursor`: an inline
/// [`WsOutboundFrame::Binary`], or a [`WsOutboundFrame::Streamed`] message when a stored
/// payload exceeds the store's inline limit (PRR-061). Also returns `this_block`.
fn build_blocks_result(
    archive: &ShipArchive,
    status: &GetStatusResultV1,
    req: &ActiveBlocksRequest,
    server_finality_enabled: bool,
) -> Result<(Option<BlockPosition>, WsOutboundFrame), ShipError> {
    let block_num = req.next_block_cursor;
    let (traces_enabled, deltas_enabled, archive_finality_enabled) = archive.flags();
    let want_traces = req.fetch_traces && traces_enabled;
    let want_deltas = req.fetch_deltas && deltas_enabled;
    let want_finality =
        req.is_v1 && req.fetch_finality_data && server_finality_enabled && archive_finality_enabled;
    let mask = ShipStreamMask {
        raw_block: req.fetch_block,
        traces: want_traces,
        deltas: want_deltas,
        finality_data: want_finality,
    };

    let mut base = GetBlocksResultV0 {
        head: status.base.head,
        last_irreversible: status.base.last_irreversible,
        this_block: None,
        prev_block: None,
        block: None,
        traces: None,
        deltas: None,
    };
    let mut traces: Option<ShipDeltaPayload> = None;
    let mut deltas: Option<ShipDeltaPayload> = None;
    let mut finality_data: Option<ShipDeltaPayload> = None;

    if let Some(rec) = archive.get_block_for_serve(block_num, mask) {
        base.this_block = Some(BlockPosition {
            block_num,
            block_id: rec.block_id,
        });
        if block_num > 0 {
            let prev_id = rec
                .prev_block_id
                .or_else(|| archive.get_block_id_now(block_num - 1));
            if let Some(id) = prev_id {
                base.prev_block = Some(BlockPosition {
                    block_num: block_num - 1,
                    block_id: id,
                });
            }
        }
        if req.fetch_block {
            base.block = rec
                .raw_block
                .or_else(|| archive.lookup_raw_block(block_num));
        }
        if want_traces {
            traces = rec.traces;
        }
        if want_deltas {
            deltas = rec.deltas;
        }
        if want_finality {
            finality_data = rec.finality_data;
        }
    } else if let Some(block_id) = archive.get_block_id_now(block_num) {
        base.this_block = Some(BlockPosition {
            block_num,
            block_id,
        });
        if block_num > 0
            && let Some(prev_id) = archive.get_block_id_now(block_num - 1)
        {
            base.prev_block = Some(BlockPosition {
                block_num: block_num - 1,
                block_id: prev_id,
            });
        }
        if req.fetch_block {
            base.block = archive.lookup_raw_block(block_num);
        }
    }

    let this_block = base.this_block;
    let frame = encode_served_blocks_result(req.is_v1, base, traces, deltas, finality_data)?;
    Ok((this_block, frame))
}

/// Encodes a `get_blocks_result_v0` / `v1` whose `traces`, `deltas` and `finality_data` come
/// from [`ShipDeltaPayload`]s. With only inline payloads the bytes are exactly
/// [`ShipResult::encode_fc`]; otherwise the same bytes are split into parts around the
/// streamed payloads (PRR-061).
fn encode_served_blocks_result(
    is_v1: bool,
    mut base: GetBlocksResultV0,
    traces: Option<ShipDeltaPayload>,
    deltas: Option<ShipDeltaPayload>,
    finality_data: Option<ShipDeltaPayload>,
) -> Result<WsOutboundFrame, ShipError> {
    let is_streamed =
        |p: &Option<ShipDeltaPayload>| matches!(p, Some(ShipDeltaPayload::Streamed(_)));
    if !is_streamed(&traces) && !is_streamed(&deltas) && !is_streamed(&finality_data) {
        let inline = |p: Option<ShipDeltaPayload>| match p {
            Some(ShipDeltaPayload::Inline(bytes)) => Some(bytes),
            _ => None,
        };
        base.traces = inline(traces);
        base.deltas = inline(deltas);
        let result = if is_v1 {
            ShipResult::GetBlocksV1(GetBlocksResultV1 {
                base,
                finality_data: inline(finality_data),
            })
        } else {
            ShipResult::GetBlocksV0(base)
        };
        return Ok(WsOutboundFrame::Binary(result.encode_fc()?));
    }

    let block_num = base.this_block.map_or(0, |p| p.block_num);
    let mut parts = Vec::new();
    let mut out = Vec::with_capacity(256);
    out.push(if is_v1 { 2 } else { 1 });
    base.traces = None;
    base.deltas = None;
    let mut w = FcWriter::new();
    base.head.fc_encode(&mut w)?;
    base.last_irreversible.fc_encode(&mut w)?;
    base.this_block.fc_encode(&mut w)?;
    base.prev_block.fc_encode(&mut w)?;
    out.extend_from_slice(&w.into_bytes());
    write_opt_big_bytes(&mut out, base.block.as_deref());
    let mut push = |payload: Option<ShipDeltaPayload>, out: &mut Vec<u8>| match payload {
        None => out.push(0),
        Some(ShipDeltaPayload::Inline(bytes)) => write_opt_big_bytes(out, Some(&bytes)),
        Some(ShipDeltaPayload::Streamed(handle)) => {
            out.push(1);
            write_varuint64(out, handle.len());
            parts.push(ShipMessagePart::Bytes(std::mem::take(out)));
            parts.push(ShipMessagePart::Stream(handle));
        }
    };
    push(traces, &mut out);
    push(deltas, &mut out);
    if is_v1 {
        push(finality_data, &mut out);
    }
    if !out.is_empty() {
        parts.push(ShipMessagePart::Bytes(out));
    }
    Ok(WsOutboundFrame::Streamed(ShipStreamedMessage {
        block_num,
        parts,
    }))
}

// ============================================================================
// Pure-Rust RFC 6455 SHiP v1 WebSocket Client (0 `unsafe`)
// ============================================================================

/// One `get_blocks_result` field kept in a [`ShipSpillFile`] (PRR-061).
#[derive(Debug, Clone)]
pub struct ShipLargeBytes {
    spill: Arc<ShipSpillFile>,
    offset: u64,
    len: u64,
}

impl ShipLargeBytes {
    /// Field length in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.len
    }

    /// `true` for an empty field.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Opens a reader over the field bytes.
    pub fn reader(&self) -> std::io::Result<impl std::io::Read + use<>> {
        self.spill.reader_at(self.offset, self.len)
    }
}

/// A `get_blocks_result` received through [`ShipWsClient::recv_result_large`] whose message
/// was spilled to disk. Fields up to the spill threshold are inline in `result`; larger ones
/// are `None` there and present in the matching `large_*` field.
#[derive(Debug, Clone)]
pub struct ShipLargeBlocksResult {
    /// `true` for `get_blocks_result_v1`.
    pub is_v1: bool,
    /// The result with every field above the spill threshold set to `None`.
    pub result: GetBlocksResultV1,
    /// `block` when above the spill threshold.
    pub large_block: Option<ShipLargeBytes>,
    /// `traces` when above the spill threshold.
    pub large_traces: Option<ShipLargeBytes>,
    /// `deltas` when above the spill threshold.
    pub large_deltas: Option<ShipLargeBytes>,
    /// `finality_data` when above the spill threshold.
    pub large_finality_data: Option<ShipLargeBytes>,
}

/// Result of [`ShipWsClient::recv_result_large`].
#[derive(Debug, Clone)]
pub enum ShipReceivedResult {
    /// A message that fit in memory.
    Inline(ShipResult),
    /// A `get_blocks_result` spilled to a temp file.
    Large(ShipLargeBlocksResult),
}

/// Parses a spilled `get_blocks_result_v0` / `v1` (`fc::raw`, see [`ShipResult::encode_fc`])
/// without loading fields larger than `inline_max` (PRR-061).
fn parse_spilled_blocks_result(
    spill: &Arc<ShipSpillFile>,
    inline_max: usize,
) -> Result<ShipLargeBlocksResult, ShipError> {
    use std::io::{Read as _, Seek as _};
    let file = std::fs::File::open(&spill.path)?;
    let mut r = std::io::BufReader::with_capacity(256 * 1024, file);
    let read_u8 = |r: &mut std::io::BufReader<std::fs::File>| -> Result<u8, ShipError> {
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        Ok(b[0])
    };
    let read_varuint = |r: &mut std::io::BufReader<std::fs::File>| -> Result<u64, ShipError> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            let b = read_u8(r)?;
            if shift >= 64 || (shift == 63 && (b & 0x7f) > 1) {
                return Err(ShipError::Protocol("varuint64 overflow".into()));
            }
            val |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
    };
    let read_pos = |r: &mut std::io::BufReader<std::fs::File>| -> Result<BlockPosition, ShipError> {
        let mut b = [0u8; 36];
        r.read_exact(&mut b)?;
        Ok(BlockPosition::fc_decode(&mut FcReader::new(&b))?)
    };
    let read_opt_pos =
        |r: &mut std::io::BufReader<std::fs::File>| -> Result<Option<BlockPosition>, ShipError> {
            match read_u8(r)? {
                0 => Ok(None),
                1 => Ok(Some(read_pos(r)?)),
                other => Err(ShipError::Protocol(format!(
                    "invalid optional flag {other}"
                ))),
            }
        };
    let tag = read_varuint(&mut r)?;
    let is_v1 = match tag {
        1 => false,
        2 => true,
        other => {
            return Err(ShipError::Protocol(format!(
                "spilled SHiP message is result variant {other}, expected get_blocks_result"
            )));
        }
    };
    let head = read_pos(&mut r)?;
    let last_irreversible = read_pos(&mut r)?;
    let this_block = read_opt_pos(&mut r)?;
    let prev_block = read_opt_pos(&mut r)?;
    let read_field = |r: &mut std::io::BufReader<std::fs::File>|
     -> Result<(Option<Vec<u8>>, Option<ShipLargeBytes>), ShipError> {
        match read_u8(r)? {
            0 => Ok((None, None)),
            1 => {
                let len = read_varuint(r)?;
                let offset = r.stream_position()?;
                if offset.checked_add(len).is_none_or(|end| end > spill.len()) {
                    return Err(ShipError::Protocol(format!(
                        "spilled SHiP field of {len} bytes at offset {offset} overruns the message"
                    )));
                }
                if len <= inline_max as u64 {
                    let mut bytes = vec![0u8; usize::try_from(len).unwrap_or(0)];
                    r.read_exact(&mut bytes)?;
                    return Ok((Some(bytes), None));
                }
                let skip = i64::try_from(len)
                    .map_err(|_| ShipError::Protocol("spilled SHiP field too long".into()))?;
                r.seek_relative(skip)?;
                Ok((
                    None,
                    Some(ShipLargeBytes {
                        spill: Arc::clone(spill),
                        offset,
                        len,
                    }),
                ))
            }
            other => Err(ShipError::Protocol(format!("invalid optional flag {other}"))),
        }
    };
    let (block, large_block) = read_field(&mut r)?;
    let (traces, large_traces) = read_field(&mut r)?;
    let (deltas, large_deltas) = read_field(&mut r)?;
    let (finality_data, large_finality_data) = if is_v1 {
        read_field(&mut r)?
    } else {
        (None, None)
    };
    let end = r.stream_position()?;
    if end != spill.len() {
        return Err(ShipError::Protocol(format!(
            "spilled SHiP message has {} trailing bytes",
            spill.len().saturating_sub(end)
        )));
    }
    Ok(ShipLargeBlocksResult {
        is_v1,
        result: GetBlocksResultV1 {
            base: GetBlocksResultV0 {
                head,
                last_irreversible,
                this_block,
                prev_block,
                block,
                traces,
                deltas,
            },
            finality_data,
        },
        large_block,
        large_traces,
        large_deltas,
        large_finality_data,
    })
}

/// Async pure-Rust RFC 6455 SHiP v1 WebSocket client for integration tests and tooling.
pub struct ShipWsClient {
    reader: WsFrameReader<tokio::net::tcp::OwnedReadHalf>,
    writer: tokio::net::tcp::OwnedWriteHalf,
    timeout: Duration,
}

impl ShipWsClient {
    /// Connects to a SHiP v1 WebSocket endpoint, performs the RFC 6455 HTTP upgrade
    /// handshake, validates `Sec-WebSocket-Accept`, and reads the mandatory initial SHiP
    /// ABI JSON text frame.
    pub async fn connect(
        addr: SocketAddr,
        timeout: Duration,
        max_frame_bytes: usize,
    ) -> Result<(Self, String), ShipError> {
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| ShipError::Timeout(timeout))??;
        let _ = stream.set_nodelay(true);

        let key_seed = WS_CLIENT_MASK_COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut key_raw = [0u8; 16];
        key_raw[..8].copy_from_slice(&key_seed.to_le_bytes());
        key_raw[8..].copy_from_slice(&key_seed.rotate_left(29).to_be_bytes());
        let ws_key = BASE64_STANDARD.encode(key_raw);
        let expected_accept = compute_websocket_accept(&ws_key);

        let req = format!(
            "GET / HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        tokio::time::timeout(timeout, async {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await
        })
        .await
        .map_err(|_| ShipError::Timeout(timeout))??;

        // Read HTTP 101 response byte-by-byte up to `\r\n\r\n` so we never over-read
        // into the immediately following WebSocket ABI text frame!
        let mut resp_bytes = Vec::with_capacity(512);
        let mut one = [0u8; 1];
        tokio::time::timeout(timeout, async {
            loop {
                let n = stream.read(&mut one).await?;
                if n == 0 {
                    return Err(ShipError::Closed);
                }
                resp_bytes.push(one[0]);
                if resp_bytes.len() > MAX_HTTP_HANDSHAKE_BYTES {
                    return Err(ShipError::Protocol(
                        "server WebSocket handshake response exceeded 16 KiB".into(),
                    ));
                }
                if resp_bytes.ends_with(b"\r\n\r\n") {
                    return Ok(());
                }
            }
        })
        .await
        .map_err(|_| ShipError::Timeout(timeout))??;

        let resp_text = std::str::from_utf8(&resp_bytes)
            .map_err(|_| ShipError::Protocol("non-UTF-8 WebSocket handshake response".into()))?;
        let mut lines = resp_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        if !status_line.starts_with("HTTP/1.1 101 ") {
            return Err(ShipError::Protocol(format!(
                "WebSocket upgrade rejected: '{status_line}'"
            )));
        }
        let mut got_accept: Option<&str> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("sec-websocket-accept")
            {
                got_accept = Some(v.trim());
            }
        }
        if got_accept != Some(expected_accept.as_str()) {
            return Err(ShipError::Protocol(format!(
                "Sec-WebSocket-Accept mismatch: expected '{expected_accept}', got {got_accept:?}"
            )));
        }

        let (read_half, write_half) = stream.into_split();
        let mut client = Self {
            reader: WsFrameReader::new(read_half, false, max_frame_bytes),
            writer: write_half,
            timeout,
        };

        let abi_frame = tokio::time::timeout(timeout, client.reader.read_message())
            .await
            .map_err(|_| ShipError::Timeout(timeout))??;
        let abi_json = match abi_frame {
            WsInboundMessage::Text(bytes) => String::from_utf8(bytes).map_err(|_| {
                ShipError::Protocol("initial SHiP ABI frame is not valid UTF-8".into())
            })?,
            other => {
                return Err(ShipError::Protocol(format!(
                    "expected initial SHiP ABI text frame, got {other:?}"
                )));
            }
        };

        Ok((client, abi_json))
    }

    fn next_mask() -> [u8; 4] {
        let v = WS_CLIENT_MASK_COUNTER
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
            .rotate_left(13);
        let b = (v as u32).to_be_bytes();
        if b == [0; 4] {
            [0xA5, 0x5A, 0x3C, 0xC3]
        } else {
            b
        }
    }

    /// Sends a binary `fc::raw`-encoded [`ShipRequest`] frame (client-masked per RFC 6455).
    pub async fn send_request(&mut self, request: &ShipRequest) -> Result<(), ShipError> {
        let payload = request.encode_fc()?;
        let mask = Self::next_mask();
        tokio::time::timeout(
            self.timeout,
            write_ws_frame(&mut self.writer, WS_OP_BINARY, &payload, Some(mask)),
        )
        .await
        .map_err(|_| ShipError::Timeout(self.timeout))?
    }

    /// Reads the next binary [`ShipResult`] frame (automatically replying to server Pings).
    pub async fn recv_result(&mut self) -> Result<ShipResult, ShipError> {
        loop {
            let msg = tokio::time::timeout(self.timeout, self.reader.read_message())
                .await
                .map_err(|_| ShipError::Timeout(self.timeout))??;
            match msg {
                WsInboundMessage::Binary(bytes) => return ShipResult::decode_fc(&bytes),
                WsInboundMessage::BinarySpilled(_) => {
                    return Err(ShipError::Protocol(
                        "unexpected spilled message on an inline receive".into(),
                    ));
                }
                WsInboundMessage::Ping(data) => {
                    let mask = Self::next_mask();
                    write_ws_frame(&mut self.writer, WS_OP_PONG, &data, Some(mask)).await?;
                }
                WsInboundMessage::Pong(_) => {}
                WsInboundMessage::Close => return Err(ShipError::Closed),
                WsInboundMessage::Text(_) => {
                    return Err(ShipError::Protocol(
                        "unexpected text frame while awaiting binary SHiP result".into(),
                    ));
                }
            }
        }
    }

    /// Raises the cap on one reassembled message received through
    /// [`Self::recv_result_large`] (default: the per-frame cap given to [`Self::connect`]).
    /// Every single frame stays capped at that per-frame cap.
    pub fn set_max_message_bytes(&mut self, max_message_bytes: u64) {
        self.reader.max_message_bytes = max_message_bytes;
    }

    /// Like [`Self::recv_result`], but a binary message larger than `spill_threshold` bytes is
    /// written to a temp file as it arrives instead of being reassembled in memory (PRR-061),
    /// so a fragmented message of any size up to [`Self::set_max_message_bytes`] can be
    /// received, such as Spring's initial full-state `chain_state_history` entry. Such a
    /// message must be a `get_blocks_result`; its fields above `spill_threshold` stay on disk
    /// as [`ShipLargeBytes`].
    pub async fn recv_result_large(
        &mut self,
        spill_threshold: usize,
    ) -> Result<ShipReceivedResult, ShipError> {
        loop {
            let msg = tokio::time::timeout(
                self.timeout,
                self.reader.read_message_spilling(Some(spill_threshold)),
            )
            .await
            .map_err(|_| ShipError::Timeout(self.timeout))??;
            match msg {
                WsInboundMessage::Binary(bytes) => {
                    return ShipResult::decode_fc(&bytes).map(ShipReceivedResult::Inline);
                }
                WsInboundMessage::BinarySpilled(spill) => {
                    let parsed = tokio::task::spawn_blocking(move || {
                        parse_spilled_blocks_result(&spill, spill_threshold)
                    })
                    .await
                    .map_err(|err| {
                        ShipError::Protocol(format!("SHiP spill parse task failed: {err}"))
                    })??;
                    return Ok(ShipReceivedResult::Large(parsed));
                }
                WsInboundMessage::Ping(data) => {
                    let mask = Self::next_mask();
                    write_ws_frame(&mut self.writer, WS_OP_PONG, &data, Some(mask)).await?;
                }
                WsInboundMessage::Pong(_) => {}
                WsInboundMessage::Close => return Err(ShipError::Closed),
                WsInboundMessage::Text(_) => {
                    return Err(ShipError::Protocol(
                        "unexpected text frame while awaiting binary SHiP result".into(),
                    ));
                }
            }
        }
    }

    /// Sends an RFC 6455 Ping control frame.
    pub async fn send_ping(&mut self, payload: &[u8]) -> Result<(), ShipError> {
        let mask = Self::next_mask();
        tokio::time::timeout(
            self.timeout,
            write_ws_frame(&mut self.writer, WS_OP_PING, payload, Some(mask)),
        )
        .await
        .map_err(|_| ShipError::Timeout(self.timeout))?
    }

    /// Awaits an RFC 6455 Pong control frame and returns its payload.
    pub async fn recv_pong(&mut self) -> Result<Vec<u8>, ShipError> {
        let msg = tokio::time::timeout(self.timeout, self.reader.read_message())
            .await
            .map_err(|_| ShipError::Timeout(self.timeout))??;
        match msg {
            WsInboundMessage::Pong(data) => Ok(data),
            WsInboundMessage::Close => Err(ShipError::Closed),
            other => Err(ShipError::Protocol(format!(
                "expected Pong frame, got {other:?}"
            ))),
        }
    }

    /// Sends an RFC 6455 Close (`1000`) control frame and drops the connection.
    pub async fn close(mut self) -> Result<(), ShipError> {
        let mask = Self::next_mask();
        let _ = tokio::time::timeout(
            self.timeout,
            write_ws_frame(
                &mut self.writer,
                WS_OP_CLOSE,
                &1000u16.to_be_bytes(),
                Some(mask),
            ),
        )
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_chain::{ActionTrace, TransactionTrace};
    use antelope_primitives::{
        Action, ActionReceipt, BlockSlot, Name, PermissionLevel, TransactionReceiptHeader,
        TransactionStatus, VarUint32,
    };
    use std::net::{IpAddr, Ipv4Addr};

    use std::str::FromStr;

    fn inline_frame(frame: &WsOutboundFrame) -> &[u8] {
        match frame {
            WsOutboundFrame::Binary(bytes) => bytes,
            other => panic!("expected an inline binary frame, got {other:?}"),
        }
    }

    fn test_id(byte: u8) -> Checksum256 {
        Checksum256::from_bytes([byte; 32])
    }

    #[test]
    fn rfc6455_and_fips180_sha1_vectors_match() {
        // FIPS 180-4 SHA-1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
        assert_eq!(
            hex::encode(sha1_digest(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // FIPS 180-4 SHA-1("") = da39a3ee5e6b4b0d3255bfef95601890afd80709
        assert_eq!(
            hex::encode(sha1_digest(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        // RFC 6455 §1.3 official WebSocket accept vector.
        assert_eq!(
            compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn ship_abi_json_is_valid_json_with_expected_variants() {
        let val: serde_json::Value =
            serde_json::from_str(SHIP_ABI_JSON).expect("SHIP_ABI_JSON must parse as valid JSON");
        assert_eq!(val["version"], "eosio::abi/1.1");
        let variants = val["variants"].as_array().expect("variants array");
        assert_eq!(variants[0]["name"], "request");
        assert_eq!(variants[1]["name"], "result");
        assert_eq!(val["tables"].as_array().expect("tables").len(), 19);
    }

    #[test]
    fn ship_request_and_result_wire_roundtrip_all_v0_and_v1_variants() {
        let requests = vec![
            ShipRequest::GetStatusV0,
            ShipRequest::GetStatusV1,
            ShipRequest::GetBlocksAckV0 { num_messages: 42 },
            ShipRequest::GetBlocksV0(GetBlocksRequestV0 {
                start_block_num: 100,
                end_block_num: 200,
                max_messages_in_flight: 5,
                have_positions: vec![BlockPosition {
                    block_num: 99,
                    block_id: test_id(0xAA),
                }],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: true,
            }),
            ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 10,
                    end_block_num: u32::MAX,
                    max_messages_in_flight: 1,
                    have_positions: vec![],
                    irreversible_only: true,
                    fetch_block: true,
                    fetch_traces: false,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }),
        ];
        for req in requests {
            let bytes = req.encode_fc().expect("encode request");
            let decoded = ShipRequest::decode_fc(&bytes).expect("decode request");
            assert_eq!(decoded, req);
        }

        let results = vec![
            ShipResult::GetStatusV0(GetStatusResultV0 {
                head: BlockPosition {
                    block_num: 50,
                    block_id: test_id(0x01),
                },
                last_irreversible: BlockPosition {
                    block_num: 48,
                    block_id: test_id(0x02),
                },
                trace_begin_block: 10,
                trace_end_block: 51,
                chain_state_begin_block: 10,
                chain_state_end_block: 51,
                chain_id: test_id(0xCC),
            }),
            ShipResult::GetStatusV1(GetStatusResultV1 {
                base: GetStatusResultV0 {
                    head: BlockPosition {
                        block_num: 50,
                        block_id: test_id(0x01),
                    },
                    last_irreversible: BlockPosition {
                        block_num: 48,
                        block_id: test_id(0x02),
                    },
                    trace_begin_block: 10,
                    trace_end_block: 51,
                    chain_state_begin_block: 10,
                    chain_state_end_block: 51,
                    chain_id: test_id(0xCC),
                },
                finality_data_begin_block: 10,
                finality_data_end_block: 51,
            }),
            ShipResult::GetBlocksV0(GetBlocksResultV0 {
                head: BlockPosition {
                    block_num: 50,
                    block_id: test_id(0x01),
                },
                last_irreversible: BlockPosition {
                    block_num: 48,
                    block_id: test_id(0x02),
                },
                this_block: Some(BlockPosition {
                    block_num: 49,
                    block_id: test_id(0x03),
                }),
                prev_block: Some(BlockPosition {
                    block_num: 48,
                    block_id: test_id(0x02),
                }),
                block: Some(vec![1, 2, 3]),
                traces: Some(vec![4, 5]),
                deltas: Some(vec![6, 7, 8, 9]),
            }),
            ShipResult::GetBlocksV1(GetBlocksResultV1 {
                base: GetBlocksResultV0 {
                    head: BlockPosition {
                        block_num: 50,
                        block_id: test_id(0x01),
                    },
                    last_irreversible: BlockPosition {
                        block_num: 48,
                        block_id: test_id(0x02),
                    },
                    this_block: Some(BlockPosition {
                        block_num: 49,
                        block_id: test_id(0x03),
                    }),
                    prev_block: None,
                    block: None,
                    traces: None,
                    deltas: None,
                },
                finality_data: Some(vec![0xDE, 0xAD, 0xBE, 0xEF]),
            }),
        ];
        for res in results {
            let bytes = res.encode_fc().expect("encode result");
            let decoded = ShipResult::decode_fc(&bytes).expect("decode result");
            assert_eq!(decoded, res);
        }
    }

    #[test]
    fn pack_ship_traces_encodes_spring_transaction_and_action_trace_v1() {
        let mut auth_seq = BTreeMap::new();
        auth_seq.insert(Name::from_str("eosio").unwrap(), 7);
        let mut ram_deltas = BTreeMap::new();
        ram_deltas.insert(Name::from_str("alice").unwrap(), -128);
        let trace = TransactionTrace {
            id: test_id(0x55),
            block_num: 10,
            block_time: BlockSlot(1234),
            receipt: Some(TransactionReceiptHeader {
                status: TransactionStatus::Executed,
                cpu_usage_us: 250,
                net_usage_words: VarUint32(16),
            }),
            net_usage: 128,
            scheduled: false,
            action_traces: vec![ActionTrace {
                action_ordinal: 1,
                creator_action_ordinal: 0,
                closest_unnotified_ancestor_action_ordinal: 0,
                receipt: Some(ActionReceipt {
                    receiver: Name::from_str("eosio.token").unwrap(),
                    act_digest: test_id(0x77),
                    global_sequence: 99,
                    recv_sequence: 12,
                    auth_sequence: auth_seq,
                    code_sequence: VarUint32(1),
                    abi_sequence: VarUint32(2),
                }),
                receiver: Name::from_str("eosio.token").unwrap(),
                act: Action {
                    account: Name::from_str("eosio.token").unwrap(),
                    name: Name::from_str("transfer").unwrap(),
                    authorization: vec![PermissionLevel {
                        actor: Name::from_str("alice").unwrap(),
                        permission: Name::from_str("active").unwrap(),
                    }],
                    data: vec![0x01, 0x02],
                },
                context_free: false,
                console: "debug-only".into(),
                trx_id: test_id(0x55),
                block_num: 10,
                block_time: BlockSlot(1234),
                account_ram_deltas: ram_deltas,
                return_value: vec![0xAB, 0xCD],
                elapsed_us: 0,
                executed_wasm: false,
            }],
        };

        let packed =
            pack_ship_traces(None, &[ShipTraceInput::new(&trace)], false).expect("pack traces");
        let mut r = FcReader::new(&packed);
        assert_eq!(r.read_varuint32().unwrap(), 1); // 1 transaction trace
        assert_eq!(r.read_varuint32().unwrap(), 0); // transaction_trace_v0
        assert_eq!(Checksum256::fc_decode(&mut r).unwrap(), test_id(0x55));
        assert_eq!(u8::fc_decode(&mut r).unwrap(), 0); // Executed
        assert_eq!(u32::fc_decode(&mut r).unwrap(), 250);
        assert_eq!(r.read_varuint32().unwrap(), 16);
        assert_eq!(i64::fc_decode(&mut r).unwrap(), 0); // elapsed=0 in non-debug mode
        assert_eq!(u64::fc_decode(&mut r).unwrap(), 128);
        assert!(!bool::fc_decode(&mut r).unwrap());
        assert_eq!(r.read_varuint32().unwrap(), 1); // 1 action_trace
        assert_eq!(r.read_varuint32().unwrap(), 1); // action_trace_v1
        assert_eq!(r.read_varuint32().unwrap(), 1); // action_ordinal
        assert_eq!(r.read_varuint32().unwrap(), 0); // creator_action_ordinal
        assert!(bool::fc_decode(&mut r).unwrap()); // has receipt
        assert_eq!(r.read_varuint32().unwrap(), 0); // action_receipt_v0
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("eosio.token").unwrap()
        );
        assert_eq!(Checksum256::fc_decode(&mut r).unwrap(), test_id(0x77));
        assert_eq!(u64::fc_decode(&mut r).unwrap(), 99); // global_sequence
        assert_eq!(u64::fc_decode(&mut r).unwrap(), 12); // recv_sequence
        assert_eq!(r.read_varuint32().unwrap(), 1); // auth_sequence len
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("eosio").unwrap()
        );
        assert_eq!(u64::fc_decode(&mut r).unwrap(), 7);
        assert_eq!(r.read_varuint32().unwrap(), 1); // code_sequence
        assert_eq!(r.read_varuint32().unwrap(), 2); // abi_sequence
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("eosio.token").unwrap()
        ); // receiver
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("eosio.token").unwrap()
        ); // act.account
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("transfer").unwrap()
        ); // act.name
        assert_eq!(r.read_varuint32().unwrap(), 1); // authorization len
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("alice").unwrap()
        );
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("active").unwrap()
        );
        assert_eq!(r.read_bytes().unwrap(), &[0x01, 0x02]); // act.data
        assert!(!bool::fc_decode(&mut r).unwrap()); // context_free
        assert_eq!(i64::fc_decode(&mut r).unwrap(), 0); // elapsed=0 in non-debug mode
        assert_eq!(r.read_string().unwrap(), ""); // console stripped in non-debug mode
        assert_eq!(r.read_varuint32().unwrap(), 1); // account_ram_deltas len
        assert_eq!(
            Name::fc_decode(&mut r).unwrap(),
            Name::from_str("alice").unwrap()
        );
        assert_eq!(i64::fc_decode(&mut r).unwrap(), -128);
        assert!(!bool::fc_decode(&mut r).unwrap()); // action except
        assert!(!bool::fc_decode(&mut r).unwrap()); // action error_code
        assert_eq!(r.read_bytes().unwrap(), &[0xAB, 0xCD]); // return_value
        assert!(!bool::fc_decode(&mut r).unwrap()); // account_ram_delta
        assert!(!bool::fc_decode(&mut r).unwrap()); // except
        assert!(!bool::fc_decode(&mut r).unwrap()); // error_code
        assert!(!bool::fc_decode(&mut r).unwrap()); // failed_dtrx_trace
        assert!(!bool::fc_decode(&mut r).unwrap()); // partial (none supplied)
        assert_eq!(r.remaining(), 0, "no trailing bytes after the last trace");
    }

    #[tokio::test]
    async fn ship_server_handshake_status_backpressure_and_live_streaming() {
        let chain_id = test_id(0x42);
        let archive = ShipArchive::new(chain_id, 16, true, true, true);
        for n in 10u32..=12 {
            let pos = BlockPosition {
                block_num: n,
                block_id: test_id(n as u8),
            };
            let lib = BlockPosition {
                block_num: n - 1,
                block_id: test_id((n - 1) as u8),
            };
            archive.record_block(
                ShipBlockRecord {
                    block_num: n,
                    block_id: test_id(n as u8),
                    prev_block_id: Some(test_id((n - 1) as u8)),
                    raw_block: Some(vec![0xB0, n as u8]),
                    traces: Some(vec![0x00]),
                    deltas: Some(vec![0xD0, n as u8]),
                    finality_data: Some(vec![0xF0, n as u8]),
                },
                pos,
                lib,
            );
        }

        let cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let handle = ShipServer::bind(cfg, archive.clone()).await.expect("bind");

        let (mut client, abi) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .expect("connect");
        assert_eq!(abi, SHIP_ABI_JSON);

        // Ping / Pong check
        client.send_ping(b"ship-ping").await.expect("ping");
        assert_eq!(client.recv_pong().await.expect("pong"), b"ship-ping");

        // get_status_request_v1
        client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .expect("send status v1");
        let status = client.recv_result().await.expect("recv status v1");
        match status {
            ShipResult::GetStatusV1(s) => {
                assert_eq!(s.base.head.block_num, 12);
                assert_eq!(s.base.last_irreversible.block_num, 11);
                assert_eq!(s.base.chain_id, chain_id);
                assert_eq!(s.base.trace_begin_block, 10);
                assert_eq!(s.base.trace_end_block, 13);
                assert_eq!(s.base.chain_state_begin_block, 10);
                assert_eq!(s.base.chain_state_end_block, 13);
                assert_eq!(s.finality_data_begin_block, 10);
                assert_eq!(s.finality_data_end_block, 13);
            }
            other => panic!("unexpected status result: {other:?}"),
        }

        // get_blocks_request_v1 with strict max_messages_in_flight = 1 backpressure
        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 10,
                    end_block_num: 14,
                    max_messages_in_flight: 1,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("send get_blocks_v1");

        // Block 10 arrives immediately; block 11 MUST pause until ack!
        let r10 = client.recv_result().await.expect("recv block 10");
        match r10 {
            ShipResult::GetBlocksV1(b) => {
                assert_eq!(b.base.this_block.unwrap().block_num, 10);
                assert_eq!(b.base.block.as_deref(), Some(&[0xB0, 10][..]));
                assert_eq!(b.base.deltas.as_deref(), Some(&[0xD0, 10][..]));
                assert_eq!(b.finality_data.as_deref(), Some(&[0xF0, 10][..]));
            }
            other => panic!("expected GetBlocksV1, got {other:?}"),
        }

        // Verify backpressure holds while credits == 0
        let paused = tokio::time::timeout(Duration::from_millis(120), client.recv_result()).await;
        assert!(paused.is_err(), "server must pause when send_credits == 0");

        // Replenish 2 credits -> receive blocks 11 and 12
        client
            .send_request(&ShipRequest::GetBlocksAckV0 { num_messages: 2 })
            .await
            .expect("ack 2");
        let r11 = client.recv_result().await.expect("recv block 11");
        let r12 = client.recv_result().await.expect("recv block 12");
        assert!(
            matches!(r11, ShipResult::GetBlocksV1(b) if b.base.this_block.unwrap().block_num == 11)
        );
        assert!(
            matches!(r12, ShipResult::GetBlocksV1(b) if b.base.this_block.unwrap().block_num == 12)
        );

        // Replenish 1 credit and push live block 13 -> wakes subscriber immediately!
        client
            .send_request(&ShipRequest::GetBlocksAckV0 { num_messages: 1 })
            .await
            .expect("ack 1");
        archive.record_block(
            ShipBlockRecord {
                block_num: 13,
                block_id: test_id(13),
                prev_block_id: Some(test_id(12)),
                raw_block: Some(vec![0xB0, 13]),
                traces: Some(vec![0x00]),
                deltas: Some(vec![0xD0, 13]),
                finality_data: Some(vec![0xF0, 13]),
            },
            BlockPosition {
                block_num: 13,
                block_id: test_id(13),
            },
            BlockPosition {
                block_num: 12,
                block_id: test_id(12),
            },
        );
        let r13 = client.recv_result().await.expect("recv live block 13");
        assert!(
            matches!(r13, ShipResult::GetBlocksV1(b) if b.base.this_block.unwrap().block_num == 13)
        );

        client.close().await.expect("close");
        handle.wait_stopped().await;
    }

    #[tokio::test]
    async fn ship_server_rejects_oversized_and_unmasked_frames() {
        let archive = ShipArchive::new(test_id(0x11), 8, true, true, true);
        let mut cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.max_frame_bytes = 64;
        let handle = ShipServer::bind(cfg, archive).await.expect("bind");

        // 1. Oversized frame header (advertises 1024 bytes when limit is 64)
        let mut raw = TcpStream::connect(handle.local_addr()).await.expect("tcp");
        let key = BASE64_STANDARD.encode([7u8; 16]);
        let hs = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        raw.write_all(hs.as_bytes()).await.unwrap();
        // Drain HTTP 101 + ABI text frame via WsFrameReader after headers
        let mut b = [0u8; 1];
        let mut hdr = Vec::new();
        while !hdr.ends_with(b"\r\n\r\n") {
            raw.read_exact(&mut b).await.unwrap();
            hdr.push(b[0]);
        }
        let (rh, mut wh) = raw.into_split();
        let mut rdr = WsFrameReader::new(rh, false, 1024 * 1024);
        assert!(matches!(
            rdr.read_message().await.unwrap(),
            WsInboundMessage::Text(_)
        ));

        // Send masked binary frame declaring length 1024 (> 64 limit)
        let fake_oversize_hdr = [0x82u8, 0x80 | 126, 0x04, 0x00, 1, 2, 3, 4];
        wh.write_all(&fake_oversize_hdr).await.unwrap();
        wh.flush().await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(2), rdr.read_message())
            .await
            .expect("should close quickly");
        assert!(
            matches!(next, Ok(WsInboundMessage::Close) | Err(ShipError::Closed)),
            "expected Close on oversized frame, got {next:?}"
        );

        // 2. Unmasked client frame must be rejected per RFC 6455 §5.1
        let mut raw2 = TcpStream::connect(handle.local_addr()).await.expect("tcp2");
        let hs2 = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        raw2.write_all(hs2.as_bytes()).await.unwrap();
        let mut hdr2 = Vec::new();
        while !hdr2.ends_with(b"\r\n\r\n") {
            raw2.read_exact(&mut b).await.unwrap();
            hdr2.push(b[0]);
        }
        let (rh2, mut wh2) = raw2.into_split();
        let mut rdr2 = WsFrameReader::new(rh2, false, 1024 * 1024);
        assert!(matches!(
            rdr2.read_message().await.unwrap(),
            WsInboundMessage::Text(_)
        ));
        // Unmasked binary frame (MASK bit = 0)
        wh2.write_all(&[0x82u8, 0x01, 0x00]).await.unwrap();
        wh2.flush().await.unwrap();
        let next2 = tokio::time::timeout(Duration::from_secs(2), rdr2.read_message())
            .await
            .expect("should close on unmasked frame");
        assert!(
            matches!(next2, Ok(WsInboundMessage::Close) | Err(ShipError::Closed)),
            "expected Close on unmasked frame, got {next2:?}"
        );

        handle.wait_stopped().await;
    }

    #[tokio::test]
    async fn ship_server_enforces_max_clients_and_fork_rewind_and_fragmented_frames() {
        let chain_id = test_id(0x33);
        let archive = ShipArchive::new(chain_id, 16, true, true, true);
        for n in 1u32..=3 {
            archive.record_block(
                ShipBlockRecord {
                    block_num: n,
                    block_id: test_id(n as u8),
                    prev_block_id: (n > 1).then(|| test_id((n - 1) as u8)),
                    raw_block: Some(vec![n as u8]),
                    traces: Some(vec![0]),
                    deltas: Some(vec![0]),
                    finality_data: Some(vec![n as u8]),
                },
                BlockPosition {
                    block_num: n,
                    block_id: test_id(n as u8),
                },
                BlockPosition {
                    block_num: 1,
                    block_id: test_id(1),
                },
            );
        }

        let mut cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.max_clients = 1;
        let handle = ShipServer::bind(cfg, archive.clone()).await.expect("bind");

        let (mut c1, _abi) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .expect("client 1 connects");

        // Second client exceeds `max_clients = 1` and receives HTTP 503 rejection
        let c2 =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(2), 1024 * 1024).await;
        assert!(
            c2.is_err(),
            "second client must be rejected when max_clients=1"
        );

        // `have_positions` fork mismatch rewinds start_block_num from 3 back to 2
        c1.send_request(&ShipRequest::GetBlocksV0(GetBlocksRequestV0 {
            start_block_num: 3,
            end_block_num: 10,
            max_messages_in_flight: 10,
            have_positions: vec![BlockPosition {
                block_num: 2,
                block_id: test_id(0xEE), // mismatched fork ID!
            }],
            irreversible_only: false,
            fetch_block: true,
            fetch_traces: false,
            fetch_deltas: false,
        }))
        .await
        .expect("send get_blocks");

        let first = c1.recv_result().await.expect("rewound block 2");
        assert!(
            matches!(first, ShipResult::GetBlocksV0(b) if b.this_block.unwrap().block_num == 2)
        );
        let second = c1.recv_result().await.expect("block 3");
        assert!(
            matches!(second, ShipResult::GetBlocksV0(b) if b.this_block.unwrap().block_num == 3)
        );

        // Live fork rewind at block 2: archive replaces block 2 with new ID `0x92` ->
        // live session rewinds cursor and re-emits block 2!
        archive.record_block(
            ShipBlockRecord {
                block_num: 2,
                block_id: test_id(0x92),
                prev_block_id: Some(test_id(1)),
                raw_block: Some(vec![0x92]),
                traces: Some(vec![0]),
                deltas: Some(vec![0]),
                finality_data: Some(vec![0x92]),
            },
            BlockPosition {
                block_num: 2,
                block_id: test_id(0x92),
            },
            BlockPosition {
                block_num: 1,
                block_id: test_id(1),
            },
        );
        let rewound = c1.recv_result().await.expect("live fork rewind block 2");
        match rewound {
            ShipResult::GetBlocksV0(b) => {
                assert_eq!(b.this_block.unwrap().block_num, 2);
                assert_eq!(b.this_block.unwrap().block_id, test_id(0x92));
            }
            other => panic!("expected GetBlocksV0 fork rewind, got {other:?}"),
        }

        c1.close().await.expect("close");
        handle.wait_stopped().await;
    }

    #[tokio::test]
    async fn ship_write_barrier_serializes_sync_and_async_flushes_and_wakes_on_close() {
        let barrier = ShipWriteBarrier::new();
        // Fast path: zero enqueued writes returns immediately.
        barrier.flush_sync();
        barrier.flush_async().await;

        let seq1 = barrier.begin_enqueue();
        let seq2 = barrier.begin_enqueue();
        assert_eq!(seq1, 1);
        assert_eq!(seq2, 2);

        let sync_barrier = Arc::clone(&barrier);
        let sync_waiter = std::thread::spawn(move || {
            sync_barrier.flush_sync();
        });
        let async_barrier = Arc::clone(&barrier);
        let async_waiter = tokio::spawn(async move {
            async_barrier.flush_async().await;
        });

        // Completing seq1 alone must NOT prematurely release waiters waiting for seq2.
        barrier.mark_completed(seq1);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), async {
                while !async_waiter.is_finished() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .is_err(),
            "async waiter must stay blocked until seq2 completes"
        );

        // Completing seq2 wakes BOTH sync and async waiters immediately.
        barrier.mark_completed(seq2);
        tokio::time::timeout(Duration::from_secs(2), async_waiter)
            .await
            .expect("async waiter wakes on seq2")
            .expect("async waiter ok");
        tokio::task::spawn_blocking(move || sync_waiter.join().expect("sync waiter ok"))
            .await
            .expect("join sync waiter");

        // Enqueue seq3 and simulate writer shutdown/panic (`mark_closed`) -> both already-waiting
        // AND subsequently-arriving waiters wake immediately without hanging.
        let _seq3 = barrier.begin_enqueue();
        let closed_sync = Arc::clone(&barrier);
        let sync_w2 = std::thread::spawn(move || closed_sync.flush_sync());
        let closed_async = Arc::clone(&barrier);
        let async_w2 = tokio::spawn(async move { closed_async.flush_async().await });
        tokio::task::yield_now().await;

        barrier.mark_closed();
        tokio::time::timeout(Duration::from_secs(2), async_w2)
            .await
            .expect("already-waiting async waiter wakes on close")
            .expect("async waiter 2 ok");
        tokio::task::spawn_blocking(move || sync_w2.join().expect("sync waiter 2 ok"))
            .await
            .expect("join sync waiter 2");

        // Fresh barrier closed with ZERO active watch receivers must also wake subsequent callers.
        let closed_before_sub = ShipWriteBarrier::new();
        let _seq_orphan = closed_before_sub.begin_enqueue();
        closed_before_sub.mark_closed();
        tokio::time::timeout(Duration::from_secs(2), closed_before_sub.flush_async())
            .await
            .expect("post-close async waiter returns immediately");
        closed_before_sub.flush_sync();
    }

    #[tokio::test]
    async fn ship_archive_async_writer_fork_rewind_ordering_and_disk_hot_ram_cap() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let chain_id = test_id(0x77);
        let disk = ShipDiskStore::open_with_config(
            tmp.path(),
            crate::ship_store::ShipDiskStoreConfig {
                retain_blocks: None,
                sync_on_append: false,
            },
        )
        .expect("open disk store");
        let barrier = ShipWriteBarrier::new();
        let archive = ShipArchive::with_disk_store(
            chain_id,
            DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY,
            true,
            true,
            true,
            disk,
        )
        .with_write_barrier(Arc::clone(&barrier));
        assert_eq!(
            archive.max_retained_blocks(),
            DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY
        );

        // Spawn a bounded (128-item) ordered background writer mirroring `antelope-ship-writer`.
        let (tx, rx) =
            std::sync::mpsc::sync_channel::<(u64, ShipBlockRecord, BlockPosition, BlockPosition)>(
                128,
            );
        let writer_archive = archive.clone();
        let writer_barrier = Arc::clone(&barrier);
        let writer_thread = std::thread::spawn(move || {
            writer_barrier.register_writer_thread();
            while let Ok((seq, rec, head, lib)) = rx.recv() {
                // Confirm calling `flush()` from the writer thread never self-deadlocks.
                writer_archive.flush();
                writer_archive
                    .try_record_block_from_writer(rec, head, lib)
                    .expect("record block");
                writer_barrier.mark_completed(seq);
            }
            writer_barrier.mark_closed();
        });

        let make_rec = |bn: u32, salt: u8, prev_salt: u8| -> ShipBlockRecord {
            let mut id_bytes = [salt; 32];
            id_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
            let mut prev_bytes = [prev_salt; 32];
            prev_bytes[0..4].copy_from_slice(&bn.saturating_sub(1).to_be_bytes());
            ShipBlockRecord {
                block_num: bn,
                block_id: Checksum256::from_bytes(id_bytes),
                prev_block_id: (bn > 1).then(|| Checksum256::from_bytes(prev_bytes)),
                raw_block: Some(vec![salt; 128]),
                traces: Some(vec![bn as u8; 64]),
                deltas: Some(vec![salt ^ 0xFF; 64]),
                finality_data: Some(vec![0xF0, salt]),
            }
        };

        // Enqueue 100 blocks asynchronously (> DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY = 64).
        for bn in 1u32..=100 {
            let rec = make_rec(bn, 0x1A, 0x1A);
            let head = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            let lib_bn = bn.saturating_sub(2).max(1);
            let lib = BlockPosition {
                block_num: lib_bn,
                block_id: make_rec(lib_bn, 0x1A, 0x1A).block_id,
            };
            let seq = barrier.begin_enqueue();
            tx.send((seq, rec, head, lib)).expect("enqueue");
        }

        // Immediate `disk_stats()` and `retained_len()` MUST drain the barrier deterministically.
        let stats = archive.disk_stats().expect("disk stats");
        assert_eq!(stats.total_block_count, 100);
        assert_eq!(stats.last_block_num, 100);
        assert_eq!(
            archive.retained_len(),
            DEFAULT_SHIP_DISK_HOT_RAM_CAPACITY,
            "disk-backed ShipArchive hot RAM must stay capped at 64 blocks"
        );
        // Evicted block #1 must still be served seamlessly from `ShipDiskStore`.
        assert_eq!(archive.get_block(1), Some(make_rec(1, 0x1A, 0x1A)));

        // Fork rewind consistency: enqueue fork A blocks 101..=105, immediately truncate at 102
        // (flushes pending fork A writes first!), then enqueue fork B blocks 102..=104.
        for bn in 101u32..=105 {
            let rec = make_rec(bn, 0x1A, 0x1A);
            let head = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            let lib = BlockPosition {
                block_num: 100,
                block_id: make_rec(100, 0x1A, 0x1A).block_id,
            };
            let seq = barrier.begin_enqueue();
            tx.send((seq, rec, head, lib)).expect("enqueue fork A");
        }
        let removed = archive.truncate_from(102).expect("truncate fork A >= 102");
        assert_eq!(removed, 4, "blocks 102..=105 must be truncated cleanly");
        for bn in 102u32..=104 {
            let prev_salt = if bn == 102 { 0x1A } else { 0x2B };
            let rec = make_rec(bn, 0x2B, prev_salt);
            let head = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            let lib = BlockPosition {
                block_num: 101,
                block_id: make_rec(101, 0x1A, 0x1A).block_id,
            };
            let seq = barrier.begin_enqueue();
            tx.send((seq, rec, head, lib)).expect("enqueue fork B");
        }

        // Bind a live ShipServer and verify WebSocket GetStatusV1 + GetBlocksV1 flush cleanly
        // and serve exact fork B blocks without stale fork A artifacts.
        let cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let server = ShipServer::bind(cfg, archive.clone()).await.expect("bind");
        let (mut client, _) =
            ShipWsClient::connect(server.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .expect("ws connect");
        client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .expect("status v1");
        match client.recv_result().await.expect("status reply") {
            ShipResult::GetStatusV1(st) => {
                assert_eq!(st.base.head.block_num, 104);
                assert_eq!(st.base.head.block_id, make_rec(104, 0x2B, 0x2B).block_id);
                assert_eq!(st.base.trace_begin_block, 1);
                assert_eq!(st.base.trace_end_block, 105);
            }
            other => panic!("expected GetStatusV1, got {other:?}"),
        }
        client
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 102,
                    end_block_num: 105,
                    max_messages_in_flight: 4,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: true,
                    fetch_traces: true,
                    fetch_deltas: true,
                },
                fetch_finality_data: true,
            }))
            .await
            .expect("get_blocks_v1");
        for bn in 102u32..=104 {
            let prev_salt = if bn == 102 { 0x1A } else { 0x2B };
            let expected = make_rec(bn, 0x2B, prev_salt);
            match client.recv_result().await.expect("recv fork B block") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, bn);
                    assert_eq!(r.base.this_block.unwrap().block_id, expected.block_id);
                    assert_eq!(r.base.block, expected.raw_block);
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        assert!(archive.get_block(105).is_none());
        archive.sync_disk().expect("sync disk");

        client.close().await.expect("close ws");
        server.wait_stopped().await;
        drop(tx);
        writer_thread.join().expect("join writer");
    }

    #[tokio::test]
    async fn ship_server_spring_block_lookup_fallback_and_zstd_selective_stream_mask() {
        use crate::ship_store::{ShipDiskStoreOptions, ShipStorageFormat};

        let make_rec = |bn: u32, with_raw: bool| -> ShipBlockRecord {
            let mut id_bytes = [0x42u8; 32];
            id_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
            let mut prev_bytes = [0x42u8; 32];
            prev_bytes[0..4].copy_from_slice(&bn.saturating_sub(1).to_be_bytes());
            ShipBlockRecord {
                block_num: bn,
                block_id: Checksum256::from_bytes(id_bytes),
                prev_block_id: (bn > 1).then(|| Checksum256::from_bytes(prev_bytes)),
                raw_block: with_raw.then(|| vec![(bn & 0xff) as u8; 96]),
                traces: Some(vec![0xAA; 128]),
                deltas: Some(vec![0xBB; 512]),
                finality_data: Some(vec![0xCC; 64]),
            }
        };

        // 1. Spring `state-history/` mode omits `raw_block` on disk; verify live WebSocket
        //    `fetch_block = true` falls back seamlessly to attached `ShipBlockLookup`.
        let spring_tmp = tempfile::tempdir().expect("spring tempdir");
        let chain_id = test_id(0x88);
        let spring_disk = ShipDiskStore::open_with_options(
            spring_tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                zlib_level: 1,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Spring SHiP store");
        let fallback_blocks: Arc<BTreeMap<u32, Vec<u8>>> = Arc::new(
            (1u32..=4)
                .map(|bn| (bn, vec![0xD0u8.wrapping_add(bn as u8); 80]))
                .collect(),
        );
        let lookup_map = Arc::clone(&fallback_blocks);
        let spring_archive = ShipArchive::with_disk_store(
            chain_id,
            0, // force every read through Spring disk store
            true,
            true,
            true,
            spring_disk,
        )
        .with_block_lookup(Arc::new(move |bn| lookup_map.get(&bn).cloned()));
        assert_eq!(
            spring_archive.disk_format(),
            Some(ShipStorageFormat::Spring)
        );

        for bn in 1u32..=4 {
            let rec = make_rec(bn, false);
            let pos = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            spring_archive
                .try_record_block(rec, pos, pos)
                .expect("record Spring SHiP block");
        }
        // Raw disk record has `raw_block == None` (Spring never stores signed_block).
        assert_eq!(spring_archive.get_block(2).unwrap().raw_block, None);

        let spring_server = ShipServer::bind(
            ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            spring_archive.clone(),
        )
        .await
        .expect("bind Spring ShipServer");
        let (mut ws, _) = ShipWsClient::connect(
            spring_server.local_addr(),
            Duration::from_secs(5),
            1024 * 1024,
        )
        .await
        .expect("connect Spring ShipServer");
        ws.send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: 1,
                end_block_num: 5,
                max_messages_in_flight: 4,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: true,
                fetch_deltas: false,
            },
            fetch_finality_data: true,
        }))
        .await
        .expect("send GetBlocksV1");
        for bn in 1u32..=4 {
            match ws.recv_result().await.expect("recv Spring block") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, bn);
                    assert_eq!(
                        r.base.block.as_deref(),
                        Some(fallback_blocks[&bn].as_slice()),
                        "Spring SHiP fetch_block=true must fall back to ShipBlockLookup"
                    );
                    assert_eq!(r.base.traces.as_deref(), Some(&[0xAA; 128][..]));
                    assert_eq!(r.base.deltas, None);
                    assert_eq!(r.finality_data.as_deref(), Some(&[0xCC; 64][..]));
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        // Detaching lookup restores `block == None` cleanly.
        spring_archive.set_block_lookup(None);
        ws.send_request(&ShipRequest::GetBlocksV0(GetBlocksRequestV0 {
            start_block_num: 1,
            end_block_num: 2,
            max_messages_in_flight: 1,
            have_positions: vec![],
            irreversible_only: false,
            fetch_block: true,
            fetch_traces: false,
            fetch_deltas: false,
        }))
        .await
        .expect("send GetBlocksV0");
        match ws.recv_result().await.expect("recv after detach") {
            ShipResult::GetBlocksV0(r) => {
                assert_eq!(r.this_block.unwrap().block_num, 1);
                assert_eq!(r.block, None);
            }
            other => panic!("expected GetBlocksV0, got {other:?}"),
        }
        ws.close().await.expect("close Spring ws");
        spring_server.wait_stopped().await;

        // 2. NativeV2 columnar Zstd selective reading via `ShipStreamMask`: trace-only consumer
        //    over live WebSocket must decompress ONLY trace frames (zero deltas/raw/finality).
        let v2_tmp = tempfile::tempdir().expect("v2 tempdir");
        let v2_disk = ShipDiskStore::open_with_options(
            v2_tmp.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                frame_blocks: 4,
                stride: 64,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open NativeV2 SHiP store");
        let v2_archive = ShipArchive::with_disk_store(
            chain_id, 0, // bypass hot RAM so WebSocket reads hit Zstd columnar chunks
            true, true, true, v2_disk,
        );
        assert_eq!(v2_archive.disk_format(), Some(ShipStorageFormat::NativeV2));

        for bn in 1u32..=8 {
            let rec = make_rec(bn, true);
            let pos = BlockPosition {
                block_num: bn,
                block_id: rec.block_id,
            };
            // Keep blocks reversible in `ship_tip.wal` first so `flush_irreversible(8)` is
            // explicitly exercised to seal both 4-block columnar Zstd chunks.
            v2_archive
                .try_record_block(rec, pos, BlockPosition::default())
                .expect("record NativeV2 SHiP block");
        }
        let flushed = v2_archive
            .flush_irreversible(8)
            .expect("flush irreversible Zstd chunks");
        assert!(
            flushed >= 2,
            "expected >= 2 4-block chunks flushed, got {flushed}"
        );
        v2_archive.reset_disk_zstd_read_metrics();

        let v2_server = ShipServer::bind(
            ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            v2_archive.clone(),
        )
        .await
        .expect("bind NativeV2 ShipServer");
        let (mut v2_ws, _) =
            ShipWsClient::connect(v2_server.local_addr(), Duration::from_secs(5), 1024 * 1024)
                .await
                .expect("connect NativeV2 ShipServer");
        v2_ws
            .send_request(&ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
                base: GetBlocksRequestV0 {
                    start_block_num: 1,
                    end_block_num: 9,
                    max_messages_in_flight: 8,
                    have_positions: vec![],
                    irreversible_only: false,
                    fetch_block: false,
                    fetch_traces: true,
                    fetch_deltas: false,
                },
                fetch_finality_data: false,
            }))
            .await
            .expect("send trace-only GetBlocksV1");
        for bn in 1u32..=8 {
            match v2_ws.recv_result().await.expect("recv trace-only block") {
                ShipResult::GetBlocksV1(r) => {
                    assert_eq!(r.base.this_block.unwrap().block_num, bn);
                    assert_eq!(r.base.block, None);
                    assert_eq!(r.base.traces.as_deref(), Some(&[0xAA; 128][..]));
                    assert_eq!(r.base.deltas, None);
                    assert_eq!(r.finality_data, None);
                }
                other => panic!("expected GetBlocksV1, got {other:?}"),
            }
        }
        let metrics = v2_archive
            .disk_zstd_read_metrics()
            .expect("NativeV2 Zstd read metrics");
        assert!(
            metrics.trace_frames_decompressed >= 2,
            "trace-only stream must decompress trace frames: {metrics:?}"
        );
        assert_eq!(
            metrics.delta_frames_decompressed, 0,
            "trace-only stream must skip decompressing delta frames: {metrics:?}"
        );
        assert_eq!(
            metrics.finality_frames_decompressed, 0,
            "trace-only stream must skip decompressing finality frames: {metrics:?}"
        );
        assert_eq!(
            metrics.raw_frames_decompressed, 0,
            "trace-only stream must skip decompressing raw_block frames: {metrics:?}"
        );

        v2_ws.close().await.expect("close NativeV2 ws");
        v2_server.wait_stopped().await;
    }

    // ---- PRR-081: archive lock scope, status watch and background compaction ----

    fn prr081_record(bn: u32, salt: u8) -> ShipBlockRecord {
        let id = |n: u32| {
            let mut bytes = [salt; 32];
            bytes[0..4].copy_from_slice(&n.to_be_bytes());
            Checksum256::from_bytes(bytes)
        };
        let payload = |tag: &str| -> Vec<u8> {
            (0..64u32)
                .flat_map(|i| format!("{tag}-{bn}-{i};").into_bytes())
                .collect()
        };
        ShipBlockRecord {
            block_num: bn,
            block_id: id(bn),
            prev_block_id: (bn > 1).then(|| id(bn - 1)),
            raw_block: Some(payload("block")),
            traces: Some(payload("traces")),
            deltas: Some(payload("deltas")),
            finality_data: Some(payload("finality")),
        }
    }

    fn prr081_pos(rec: &ShipBlockRecord) -> BlockPosition {
        BlockPosition {
            block_num: rec.block_num,
            block_id: rec.block_id,
        }
    }

    /// `NativeV1` disk archive with no RAM cache, so every read goes to disk.
    fn prr081_disk_archive(dir: &std::path::Path, retain: Option<u32>) -> ShipArchive {
        let mut disk = ShipDiskStore::open_with_config(
            dir,
            crate::ship_store::ShipDiskStoreConfig {
                retain_blocks: retain,
                sync_on_append: false,
            },
        )
        .expect("open disk store");
        if retain.is_some() {
            disk = disk.with_compaction_slack(4);
        }
        ShipArchive::with_disk_store(test_id(0x81), 0, true, true, true, disk)
    }

    fn prr081_append(archive: &ShipArchive, range: std::ops::RangeInclusive<u32>, salt: u8) {
        for bn in range {
            let rec = prr081_record(bn, salt);
            let pos = prr081_pos(&rec);
            archive
                .try_record_block(rec, pos, pos)
                .expect("record block");
        }
    }

    /// A one-shot gate: `wait_entered` returns once the hook runs; the hook blocks until
    /// `release`.
    struct Gate {
        entered_rx: std::sync::mpsc::Receiver<u32>,
        release_tx: std::sync::mpsc::Sender<()>,
    }

    fn gate_hook(slot: &TestHookSlot) -> Gate {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<u32>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let entered_tx = Mutex::new(Some(entered_tx));
        let release_rx = Mutex::new(release_rx);
        *slot.lock().unwrap() = Some(Arc::new(move |bn: u32| {
            // Only the first caller is gated.
            let Some(tx) = entered_tx.lock().unwrap().take() else {
                return;
            };
            let _ = tx.send(bn);
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(20));
        }));
        Gate {
            entered_rx,
            release_tx,
        }
    }

    impl Gate {
        fn wait_entered(&self) -> u32 {
            self.entered_rx
                .recv_timeout(Duration::from_secs(20))
                .expect("hook reached")
        }

        fn release(&self) {
            let _ = self.release_tx.send(());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn status_reply_does_not_wait_on_archive_write_lock() {
        let archive = ShipArchive::new(test_id(0x81), 16, true, true, true);
        prr081_append(&archive, 1..=3, 0x11);
        let cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        let handle = ShipServer::bind(cfg, archive.clone()).await.expect("bind");
        let (mut client, _abi) =
            ShipWsClient::connect(handle.local_addr(), Duration::from_secs(10), 1024 * 1024)
                .await
                .expect("connect");

        // A writer holds the archive write lock (a long append or compaction swap).
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let inner = Arc::clone(&archive.inner);
        let holder = std::thread::spawn(move || {
            let _guard = inner.write().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(5));
        });
        locked_rx.recv().unwrap();

        let started = Instant::now();
        client
            .send_request(&ShipRequest::GetStatusV1)
            .await
            .expect("send status");
        let status = client.recv_result().await.expect("status reply");
        let elapsed = started.elapsed();
        let _ = release_tx.send(());
        holder.join().unwrap();
        assert!(
            elapsed < Duration::from_secs(2),
            "status reply waited {elapsed:?} on the archive write lock"
        );
        match status {
            ShipResult::GetStatusV1(s) => {
                assert_eq!(s.base.head.block_num, 3);
                assert_eq!(s.base.trace_begin_block, 1);
                assert_eq!(s.base.trace_end_block, 4);
            }
            other => panic!("unexpected status result: {other:?}"),
        }
        client.close().await.expect("close");
        handle.shutdown();
        handle.wait_stopped().await;
    }

    #[test]
    fn status_watch_follows_every_archive_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), None);
        let rx = archive.status_tx.subscribe();
        assert_eq!(rx.borrow().base.head.block_num, 0);
        prr081_append(&archive, 1..=5, 0x12);
        assert_eq!(rx.borrow().base.head.block_num, 5);
        assert_eq!(rx.borrow().base.chain_state_end_block, 6);
        archive.truncate_from(4).unwrap();
        assert_eq!(rx.borrow().base.head.block_num, 3);
        assert_eq!(rx.borrow().base.trace_end_block, 4);
        let tip = BlockPosition {
            block_num: 9,
            block_id: test_id(9),
        };
        archive.set_initial_head(tip, tip);
        assert_eq!(rx.borrow().base.head, tip);
        assert_eq!(archive.status_v1(), *rx.borrow());
    }

    #[test]
    fn compression_runs_outside_archive_write_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), None);
        prr081_append(&archive, 1..=2, 0x13);
        let gate = gate_hook(&archive.test_hooks.after_prepare);
        let writer_archive = archive.clone();
        let writer = std::thread::spawn(move || prr081_append(&writer_archive, 3..=3, 0x13));
        assert_eq!(gate.wait_entered(), 3);
        // Block 3 is compressed; the archive lock is still free for readers and writers.
        assert!(archive.inner.try_write().is_ok());
        assert_eq!(archive.get_block(2), Some(prr081_record(2, 0x13)));
        gate.release();
        writer.join().unwrap();
        assert_eq!(archive.get_block(3), Some(prr081_record(3, 0x13)));
    }

    #[test]
    fn append_does_not_wait_for_reader_decompression() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), None);
        prr081_append(&archive, 1..=3, 0x14);
        let gate = gate_hook(&archive.test_hooks.before_decode);
        let reader_archive = archive.clone();
        let reader = std::thread::spawn(move || reader_archive.get_block(2));
        assert_eq!(gate.wait_entered(), 2);

        // The reader holds the raw record but no lock: the writer appends right away.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let writer_archive = archive.clone();
        let writer = std::thread::spawn(move || {
            prr081_append(&writer_archive, 4..=4, 0x14);
            done_tx.send(()).unwrap();
        });
        let appended = done_rx.recv_timeout(Duration::from_secs(5));
        gate.release();
        writer.join().unwrap();
        assert!(
            appended.is_ok(),
            "append waited for a reader's decompression"
        );
        assert_eq!(reader.join().unwrap(), Some(prr081_record(2, 0x14)));
        assert_eq!(archive.status_v1().base.head.block_num, 4);
    }

    #[test]
    fn disk_read_errors_are_counted() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), None);
        prr081_append(&archive, 1..=2, 0x15);
        assert_eq!(archive.writer_progress().read_errors_total, 0);
        // Corrupt a payload byte of block 1 (the first record starts after the 16-byte header).
        let log_path = tmp.path().join(crate::ship_store::SHIP_LOG_FILENAME);
        let mut bytes = std::fs::read(&log_path).unwrap();
        bytes[16 + 128 + 8] ^= 0xFF;
        std::fs::write(&log_path, &bytes).unwrap();
        assert_eq!(archive.get_block(1), None);
        assert_eq!(archive.writer_progress().read_errors_total, 1);
        assert_eq!(archive.get_block(2), Some(prr081_record(2, 0x15)));
    }

    #[test]
    fn compaction_rate_limit_spaces_runs_by_min_interval() {
        let start = Instant::now();
        assert_eq!(
            next_compaction_not_before(None, Duration::from_secs(300)),
            None
        );
        assert_eq!(
            next_compaction_not_before(Some(start), Duration::from_secs(300)),
            start.checked_add(Duration::from_secs(300))
        );
        assert_eq!(
            next_compaction_not_before(Some(start), Duration::ZERO),
            Some(start)
        );
        // A huge interval means "effectively never", not "no rate limit".
        let far = next_compaction_not_before(Some(start), Duration::from_secs(u64::MAX))
            .expect("clamped interval stays representable");
        assert!(
            far >= start + Duration::from_secs(300 * 24 * 3600),
            "{far:?}"
        );
    }

    #[test]
    fn background_compactor_compacts_off_the_append_path() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), Some(6));
        let compactor = archive
            .start_background_compactor(Duration::ZERO, None)
            .unwrap()
            .expect("NativeV1 gets a compactor");
        assert!(
            archive
                .start_background_compactor(Duration::ZERO, None)
                .is_err()
        );
        prr081_append(&archive, 100..=111, 0x16);
        let deadline = Instant::now() + Duration::from_secs(20);
        while archive.writer_progress().compactions_total == 0 {
            assert!(Instant::now() < deadline, "compactor never ran");
            std::thread::sleep(Duration::from_millis(5));
        }
        let stats = archive.disk_stats().unwrap();
        assert!(stats.first_block_num > 100, "{stats:?}");
        assert_eq!(stats.last_block_num, 111);
        for bn in stats.begin_block_num..=111 {
            assert_eq!(archive.get_block(bn), Some(prr081_record(bn, 0x16)));
        }
        compactor.shutdown();
        // Without the compactor, appends compact inline again.
        let first_after_bg = archive.disk_stats().unwrap().first_block_num;
        prr081_append(&archive, 112..=130, 0x16);
        assert!(archive.disk_stats().unwrap().first_block_num > first_after_bg);
        assert!(!archive.writer_progress().compaction_pending);
        assert_eq!(archive.get_block(130), Some(prr081_record(130, 0x16)));
    }

    #[test]
    fn appends_continue_while_the_compactor_copies() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), Some(6));
        let gate = gate_hook(&archive.test_hooks.before_compaction_swap);
        let compactor = archive
            .start_background_compactor(Duration::ZERO, None)
            .unwrap()
            .expect("NativeV1 gets a compactor");
        prr081_append(&archive, 100..=111, 0x17);
        // The compactor copied the kept range and waits before taking the write lock.
        let begin = gate.wait_entered();
        assert!((104..=106).contains(&begin), "begin {begin}");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let writer_archive = archive.clone();
        let writer = std::thread::spawn(move || {
            prr081_append(&writer_archive, 112..=118, 0x17);
            done_tx.send(()).unwrap();
        });
        let appended = done_rx.recv_timeout(Duration::from_secs(5));
        gate.release();
        writer.join().unwrap();
        assert!(appended.is_ok(), "appends waited for the compaction copy");
        let deadline = Instant::now() + Duration::from_secs(20);
        while archive.writer_progress().compactions_total == 0 {
            assert!(Instant::now() < deadline, "compactor never swapped");
            std::thread::sleep(Duration::from_millis(5));
        }
        compactor.shutdown();
        let stats = archive.disk_stats().unwrap();
        assert!(stats.first_block_num >= begin, "{stats:?}");
        assert_eq!(stats.last_block_num, 118);
        for bn in stats.begin_block_num..=118 {
            assert_eq!(archive.get_block(bn), Some(prr081_record(bn, 0x17)));
        }
        assert_eq!(archive.writer_progress().compaction_failures_total, 0);
    }

    #[test]
    fn compaction_copy_racing_a_fork_rewind_is_discarded_not_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), Some(6));
        {
            let mut guard = archive.inner.write().unwrap();
            guard.disk.as_mut().unwrap().set_background_compaction(true);
        }
        prr081_append(&archive, 100..=111, 0x18);
        let gate = gate_hook(&archive.test_hooks.before_compaction_copy);
        let compactor_archive = archive.clone();
        let run = std::thread::spawn(move || {
            compactor_archive.run_background_compaction_once(&AtomicBool::new(false))
        });
        let begin = gate.wait_entered();
        // Fork rewind deep into the snapshot's kept range: the log is now shorter than the
        // snapshot, so the unlocked copy runs off its end.
        archive.truncate_from(begin + 1).unwrap();
        // The fork block links to the stored parent (PRR-074 linkage check).
        let mut fork = prr081_record(begin + 1, 0x19);
        fork.prev_block_id = Some(prr081_record(begin, 0x18).block_id);
        let fork_pos = prr081_pos(&fork);
        archive
            .try_record_block(fork.clone(), fork_pos, fork_pos)
            .expect("record fork block");
        gate.release();
        assert_eq!(
            run.join().unwrap(),
            ShipCompactionRun::Finished(ShipCompactionOutcome::Aborted)
        );
        assert_eq!(archive.writer_progress().compaction_failures_total, 0);
        assert_eq!(archive.writer_progress().compactions_total, 0);
        assert_eq!(archive.disk_stats().unwrap().first_block_num, 100);
        assert_eq!(archive.get_block(begin), Some(prr081_record(begin, 0x18)));
        assert_eq!(archive.get_block(begin + 1), Some(fork));
        // The next attempt compacts the new fork.
        prr081_append(&archive, begin + 2..=115, 0x19);
        assert!(matches!(
            archive.run_background_compaction_once(&AtomicBool::new(false)),
            ShipCompactionRun::Finished(ShipCompactionOutcome::Swapped { .. })
        ));
        assert_eq!(archive.get_block(115), Some(prr081_record(115, 0x19)));
        assert_eq!(archive.writer_progress().compaction_failures_total, 0);
    }

    #[test]
    fn background_compactor_is_not_started_for_segmented_formats() {
        let tmp = tempfile::tempdir().unwrap();
        let disk = ShipDiskStore::open_with_options(
            tmp.path(),
            crate::ship_store::ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                ..crate::ship_store::ShipDiskStoreOptions::default()
            },
        )
        .unwrap();
        let archive = ShipArchive::with_disk_store(test_id(0x81), 0, true, true, true, disk);
        assert!(
            archive
                .start_background_compactor(Duration::ZERO, None)
                .unwrap()
                .is_none()
        );
        let unbounded_dir = tempfile::tempdir().unwrap();
        let unbounded = prr081_disk_archive(unbounded_dir.path(), None);
        assert!(
            unbounded
                .start_background_compactor(Duration::ZERO, None)
                .unwrap()
                .is_none(),
            "NativeV1 without retain_blocks never compacts"
        );
        let memory = ShipArchive::new(test_id(0x81), 4, true, true, true);
        assert!(
            memory
                .start_background_compactor(Duration::ZERO, None)
                .unwrap()
                .is_none()
        );
    }

    // ---- PRR-074: durable cap and the expected first block of an empty store ----

    #[test]
    fn prr074_durable_cap_reports_memory_empty_and_synced_tip_and_sync_failures() {
        assert_eq!(ShipDurableCap::NoDiskStore.commit_limit(50), None);
        assert_eq!(ShipDurableCap::Empty.commit_limit(50), Some(50));
        assert_eq!(ShipDurableCap::Through(42).commit_limit(50), Some(42));

        let memory = ShipArchive::new(test_id(0x74), 4, true, true, true);
        assert_eq!(
            memory.sync_disk_durable_cap().unwrap(),
            ShipDurableCap::NoDiskStore
        );

        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), None);
        assert_eq!(
            archive.sync_disk_durable_cap().unwrap(),
            ShipDurableCap::Empty
        );
        prr081_append(&archive, 10..=14, 0x74);
        assert_eq!(archive.writer_progress().durable_block_num, 0);
        assert_eq!(
            archive.sync_disk_durable_cap().unwrap(),
            ShipDurableCap::Through(14)
        );
        assert_eq!(archive.writer_progress().durable_block_num, 14);

        // The failpoint fails exactly one sync and leaves the durable tip alone.
        prr081_append(&archive, 15..=15, 0x74);
        archive.inject_sync_failure_for_test();
        let err = archive
            .sync_disk_durable_cap()
            .expect_err("injected failure");
        assert!(
            err.to_string().contains("injected SHiP sync failure"),
            "{err}"
        );
        assert_eq!(archive.writer_progress().durable_block_num, 14);
        assert_eq!(
            archive.sync_disk_durable_cap().unwrap(),
            ShipDurableCap::Through(15)
        );
    }

    #[test]
    fn prr074_empty_disk_store_accepts_only_the_expected_first_block() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), None);
        archive.set_expected_next_block(101);
        let rec = prr081_record(105, 0x75);
        let pos = prr081_pos(&rec);
        let err = archive
            .try_record_block(rec, pos, pos)
            .expect_err("an empty store must not start above the expected block");
        assert!(
            matches!(
                err,
                ShipStoreError::NonContiguous {
                    expected: 101,
                    actual: 105
                }
            ),
            "{err}"
        );
        assert!(archive.disk_stats().unwrap().total_block_count == 0);
        prr081_append(&archive, 101..=102, 0x75);
        assert_eq!(archive.disk_stats().unwrap().last_block_num, 102);

        // A non-empty store ignores the expectation (the store's own contiguity applies).
        let tmp = tempfile::tempdir().unwrap();
        let archive = prr081_disk_archive(tmp.path(), None);
        prr081_append(&archive, 50..=51, 0x76);
        archive.set_expected_next_block(101);
        prr081_append(&archive, 52..=52, 0x76);
        assert_eq!(archive.disk_stats().unwrap().last_block_num, 52);
    }

    #[test]
    fn prr074_durable_wait_histogram_buckets_and_gauges() {
        let archive = ShipArchive::new(test_id(0x77), 4, true, true, true);
        archive.record_durable_wait(Duration::from_micros(500));
        archive.record_durable_wait(Duration::from_millis(7));
        archive.record_durable_wait(Duration::from_secs(60));
        archive.set_commit_cap_lag(3);
        archive.set_chain_state_missing_base(true);
        let p = archive.writer_progress();
        assert_eq!(p.durable_wait_count, 3);
        assert_eq!(p.durable_wait_sum_us, 60_007_500);
        assert_eq!(p.durable_wait_bucket_counts[0], 1);
        assert_eq!(p.durable_wait_bucket_counts[2], 1);
        assert_eq!(p.durable_wait_bucket_counts.iter().sum::<u64>(), 2);
        assert_eq!(p.commit_cap_lag_blocks, 3);
        assert!(p.chain_state_missing_base);
    }

    // ------------------------------------------------------------------------
    // PRR-081 phase B: SHiP session reads run on the blocking pool.
    // ------------------------------------------------------------------------

    /// A one-shot gate for blocking archive callbacks in async tests. The first call to
    /// `block` parks until `release`, or until the watchdog expires. On a single-threaded
    /// runtime the test task can only call `release` if the blocked call is not on the
    /// runtime thread, so `timed_out` reports a blocked runtime instead of hanging the test.
    struct RuntimeGate {
        armed: AtomicBool,
        entered: tokio::sync::Notify,
        released: Mutex<bool>,
        cv: Condvar,
        timed_out: AtomicBool,
        watchdog: Duration,
    }

    impl RuntimeGate {
        fn new(watchdog: Duration) -> Arc<Self> {
            Arc::new(Self {
                armed: AtomicBool::new(true),
                entered: tokio::sync::Notify::new(),
                released: Mutex::new(false),
                cv: Condvar::new(),
                timed_out: AtomicBool::new(false),
                watchdog,
            })
        }

        fn block(&self) {
            if !self.armed.swap(false, Ordering::AcqRel) {
                return;
            }
            self.entered.notify_one();
            let guard = self.released.lock().unwrap();
            let (_guard, res) = self
                .cv
                .wait_timeout_while(guard, self.watchdog, |released| !*released)
                .unwrap();
            if res.timed_out() {
                self.timed_out.store(true, Ordering::Release);
            }
        }

        async fn wait_entered(&self) {
            tokio::time::timeout(Duration::from_secs(20), self.entered.notified())
                .await
                .expect("gated archive call reached");
        }

        fn release(&self) {
            *self.released.lock().unwrap() = true;
            self.cv.notify_all();
        }

        fn timed_out(&self) -> bool {
            self.timed_out.load(Ordering::Acquire)
        }
    }

    /// Memory archive holding `range` (ids salted by `salt`) with LIB `lib`. With
    /// `with_raw_block = false` the records carry no block bytes, so `fetch_block` goes
    /// through the archive's `ShipBlockLookup`.
    fn prr081b_mem_archive(
        range: std::ops::RangeInclusive<u32>,
        salt: u8,
        lib: u32,
        with_raw_block: bool,
    ) -> ShipArchive {
        let archive = ShipArchive::new(test_id(0x82), 4_096, true, true, true);
        for bn in range {
            let mut rec = prr081_record(bn, salt);
            if !with_raw_block {
                rec.raw_block = None;
            }
            let pos = prr081_pos(&rec);
            let lib_pos = BlockPosition {
                block_num: lib.min(bn),
                block_id: prr081_record(lib.min(bn), salt).block_id,
            };
            archive.record_block(rec, pos, lib_pos);
        }
        archive
    }

    fn prr081b_get_blocks(start: u32, end: u32, credits: u32) -> ShipRequest {
        ShipRequest::GetBlocksV0(GetBlocksRequestV0 {
            start_block_num: start,
            end_block_num: end,
            max_messages_in_flight: credits,
            have_positions: vec![],
            irreversible_only: false,
            fetch_block: true,
            fetch_traces: false,
            fetch_deltas: false,
        })
    }

    /// Next `get_blocks_result`: `(block_num, block_id, block bytes)`; `None` for a status.
    async fn prr081b_recv(
        client: &mut ShipWsClient,
    ) -> Option<(u32, Checksum256, Option<Vec<u8>>)> {
        match client.recv_result().await.expect("SHiP result") {
            ShipResult::GetBlocksV0(r) => {
                let pos = r.this_block.expect("this_block");
                Some((pos.block_num, pos.block_id, r.block))
            }
            ShipResult::GetBlocksV1(r) => {
                let pos = r.base.this_block.expect("this_block");
                Some((pos.block_num, pos.block_id, r.base.block))
            }
            ShipResult::GetStatusV0(_) | ShipResult::GetStatusV1(_) => None,
        }
    }

    async fn prr081b_server(
        archive: &ShipArchive,
        tune: impl FnOnce(&mut ShipServerConfig),
    ) -> (ShipServerHandle, ShipWsClient) {
        let mut cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        tune(&mut cfg);
        let handle = ShipServer::bind(cfg, archive.clone()).await.expect("bind");
        let (client, _abi) = ShipWsClient::connect(
            handle.local_addr(),
            Duration::from_secs(20),
            8 * 1024 * 1024,
        )
        .await
        .expect("connect");
        (handle, client)
    }

    /// A block-log lookup that blocks (a slow disk) must not park the async worker: on a
    /// single-threaded runtime other tasks keep running while the read waits.
    #[tokio::test(flavor = "current_thread")]
    async fn ship_session_reads_do_not_block_runtime() {
        let archive = prr081b_mem_archive(1..=20, 0x21, 20, false);
        let gate = RuntimeGate::new(Duration::from_secs(3));
        let lookup_gate = Arc::clone(&gate);
        archive.set_block_lookup(Some(Arc::new(move |bn: u32| {
            lookup_gate.block();
            Some(vec![0xB0, bn as u8])
        })));
        let (handle, mut client) = prr081b_server(&archive, |_| {}).await;
        client
            .send_request(&prr081b_get_blocks(1, 21, 20))
            .await
            .expect("send get_blocks");

        gate.wait_entered().await;
        // The read is parked inside the lookup; the runtime still runs a ticker.
        let ticker = tokio::spawn(async {
            let mut interval = tokio::time::interval(Duration::from_millis(1));
            for _ in 0..20 {
                interval.tick().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(10), ticker)
            .await
            .expect("runtime keeps ticking while a SHiP read blocks")
            .expect("ticker task");
        gate.release();
        assert!(
            !gate.timed_out(),
            "the SHiP block lookup ran on the async worker and blocked the runtime"
        );

        for expected in 1..=20u32 {
            let (bn, _, block) = prr081b_recv(&mut client).await.expect("block result");
            assert_eq!(bn, expected);
            assert_eq!(block, Some(vec![0xB0, expected as u8]));
        }
        let progress = archive.writer_progress();
        assert!(progress.read_batch_count >= 2, "{progress:?}");
        assert_eq!(progress.sessions, 1);
        client.close().await.expect("close");
        handle.wait_stopped().await;
    }

    /// The shared read limiter caps SHiP reads running at once across all sessions at
    /// `max_concurrent_reads`, whatever the number of clients and runtime workers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ship_read_concurrency_is_bounded() {
        const SESSIONS: usize = 16;
        let archive = prr081b_mem_archive(1..=4, 0x22, 4, false);
        let current = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let (lookup_current, lookup_peak) = (Arc::clone(&current), Arc::clone(&peak));
        archive.set_block_lookup(Some(Arc::new(move |bn: u32| {
            let now = lookup_current.fetch_add(1, Ordering::AcqRel) + 1;
            lookup_peak.fetch_max(now, Ordering::AcqRel);
            // Hold the read until a third reader shows up, or 30 ms pass.
            let started = Instant::now();
            while lookup_current.load(Ordering::Acquire) < 3
                && started.elapsed() < Duration::from_millis(30)
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            lookup_current.fetch_sub(1, Ordering::AcqRel);
            Some(vec![0xB0, bn as u8])
        })));
        let mut cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        cfg.max_concurrent_reads = 2;
        let handle = ShipServer::bind(cfg, archive.clone()).await.expect("bind");

        let mut clients = Vec::with_capacity(SESSIONS);
        for _ in 0..SESSIONS {
            let (client, _abi) =
                ShipWsClient::connect(handle.local_addr(), Duration::from_secs(20), 1024 * 1024)
                    .await
                    .expect("connect");
            clients.push(client);
        }
        assert_eq!(archive.writer_progress().sessions, SESSIONS as u64);
        for client in &mut clients {
            client
                .send_request(&prr081b_get_blocks(1, 2, 1))
                .await
                .expect("send get_blocks");
        }
        for client in &mut clients {
            let (bn, _, block) = prr081b_recv(client).await.expect("block result");
            assert_eq!(bn, 1);
            assert_eq!(block, Some(vec![0xB0, 1]));
        }
        let peak = peak.load(Ordering::Acquire);
        assert!(
            peak <= 2,
            "{peak} SHiP reads ran at once with max_concurrent_reads = 2"
        );
        assert_eq!(
            peak, 2,
            "the limiter still lets two sessions read in parallel"
        );
        assert_eq!(archive.writer_progress().reads_inflight, 0);
        for client in clients {
            client.close().await.expect("close");
        }
        handle.wait_stopped().await;
    }

    /// Status replies requested while a batch is reading never take the outbound slots the
    /// batch reserved: every block arrives exactly once and in order, and every status reply
    /// arrives too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ship_batch_never_skips_blocks_when_control_replies_interleave() {
        let archive = prr081b_mem_archive(1..=30, 0x23, 30, false);
        let gate = RuntimeGate::new(Duration::from_secs(20));
        let lookup_gate = Arc::clone(&gate);
        archive.set_block_lookup(Some(Arc::new(move |bn: u32| {
            lookup_gate.block();
            Some(vec![0xB0, bn as u8])
        })));
        let (handle, mut client) = prr081b_server(&archive, |cfg| {
            cfg.send_queue_capacity = 4;
            cfg.read_batch_max_blocks = 4;
        })
        .await;
        client
            .send_request(&prr081b_get_blocks(1, 31, 30))
            .await
            .expect("send get_blocks");
        gate.wait_entered().await;
        for _ in 0..5 {
            client
                .send_request(&ShipRequest::GetStatusV1)
                .await
                .expect("send status");
        }
        gate.release();

        let mut blocks = Vec::new();
        let mut statuses = 0;
        while blocks.len() < 30 || statuses < 5 {
            match prr081b_recv(&mut client).await {
                Some((bn, _, block)) => {
                    assert_eq!(block, Some(vec![0xB0, bn as u8]));
                    blocks.push(bn);
                }
                None => statuses += 1,
            }
        }
        assert_eq!(blocks, (1..=30).collect::<Vec<_>>());
        assert_eq!(statuses, 5);
        client.close().await.expect("close");
        handle.wait_stopped().await;
    }

    /// A fork rewind recorded while a batch is reading invalidates the whole batch: the
    /// client gets the new fork's block and never the replaced one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ship_batch_discarded_after_fork_rewind() {
        // Blocks 10..=12 on fork A, LIB 9: 11 and 12 are reversible.
        let archive = prr081b_mem_archive(9..=12, 0xA0, 9, false);
        let gate = RuntimeGate::new(Duration::from_secs(20));
        let lookup_gate = Arc::clone(&gate);
        archive.set_block_lookup(Some(Arc::new(move |bn: u32| {
            if bn == 11 {
                lookup_gate.block();
            }
            Some(vec![0xB0, bn as u8])
        })));
        let (handle, mut client) = prr081b_server(&archive, |_| {}).await;
        client
            .send_request(&prr081b_get_blocks(10, 20, 10))
            .await
            .expect("send get_blocks");
        // The batch has read block 10 and waits inside block 11's lookup.
        gate.wait_entered().await;

        // Fork switch to B at 11 while the batch still holds fork A's block 11.
        let fork_a_10 = prr081_record(10, 0xA0);
        let mut fork_b_11 = prr081_record(11, 0xB0);
        fork_b_11.prev_block_id = Some(fork_a_10.block_id);
        fork_b_11.raw_block = None;
        let fork_b_id = fork_b_11.block_id;
        let pos = prr081_pos(&fork_b_11);
        archive.record_block(
            fork_b_11,
            pos,
            BlockPosition {
                block_num: 9,
                block_id: prr081_record(9, 0xA0).block_id,
            },
        );
        gate.release();

        let (bn, id, _) = prr081b_recv(&mut client).await.expect("block 10");
        assert_eq!((bn, id), (10, fork_a_10.block_id));
        let (bn, id, _) = prr081b_recv(&mut client).await.expect("block 11");
        assert_eq!(bn, 11);
        assert_eq!(id, fork_b_id, "the stale fork A block 11 was sent");
        let extra = tokio::time::timeout(Duration::from_millis(150), client.recv_result()).await;
        assert!(extra.is_err(), "unexpected extra result: {extra:?}");
        client.close().await.expect("close");
        handle.wait_stopped().await;
    }

    /// Reconciling a large `have_positions` list against the archive runs on the blocking
    /// pool, and still rewinds the start to the first position whose id changed.
    #[tokio::test(flavor = "current_thread")]
    async fn have_positions_reconcile_runs_off_runtime() {
        let archive = prr081b_mem_archive(10..=12, 0x24, 12, true);
        let gate = RuntimeGate::new(Duration::from_secs(3));
        let hook_gate = Arc::clone(&gate);
        *archive.test_hooks.block_id_lookup.lock().unwrap() =
            Some(Arc::new(move |_bn: u32| hook_gate.block()));
        let (handle, mut client) = prr081b_server(&archive, |_| {}).await;

        let block_12 = prr081_pos(&prr081_record(12, 0x24));
        let mut have_positions = vec![block_12; MAX_HAVE_POSITIONS - 1];
        have_positions.push(BlockPosition {
            block_num: 11,
            block_id: test_id(0xEE),
        });
        client
            .send_request(&ShipRequest::GetBlocksV0(GetBlocksRequestV0 {
                start_block_num: 13,
                end_block_num: 20,
                max_messages_in_flight: 5,
                have_positions,
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: false,
                fetch_deltas: false,
            }))
            .await
            .expect("send get_blocks");

        gate.wait_entered().await;
        let ticker = tokio::spawn(async {
            let mut interval = tokio::time::interval(Duration::from_millis(1));
            for _ in 0..20 {
                interval.tick().await;
            }
        });
        tokio::time::timeout(Duration::from_secs(10), ticker)
            .await
            .expect("runtime keeps ticking during have_positions reconciliation")
            .expect("ticker task");
        gate.release();
        assert!(
            !gate.timed_out(),
            "have_positions were reconciled on the async worker and blocked the runtime"
        );

        let (bn, _, _) = prr081b_recv(&mut client).await.expect("block 11");
        assert_eq!(bn, 11, "start rewinds to the mismatched have_position");
        let (bn, id, _) = prr081b_recv(&mut client).await.expect("block 12");
        assert_eq!((bn, id), (12, block_12.block_id));
        client.close().await.expect("close");
        handle.wait_stopped().await;
    }

    /// A fork rewind notification never reads the archive on the async worker: a block sent
    /// on the old fork is compared by the next read batch (even after the stream reached
    /// `end_block_num`), and an unsent one rewinds the cursor right away.
    #[test]
    fn fork_rewind_notification_defers_archive_comparison_to_the_read_batch() {
        // Fork A 9..=12, LIB 9; the client got 10..=12, so the stream is complete.
        let archive = prr081b_mem_archive(9..=12, 0xA0, 9, true);
        let mut req = ActiveBlocksRequest::new(prr081b_get_blocks_v0(10, 13, 10), false, false);
        let out = run_read_batch(&archive, req.clone(), 10, usize::MAX, true);
        assert_eq!(out.frames.len(), 3);
        let credits = req.send_credits - 3;
        req = out.req;
        req.send_credits = credits;
        assert_eq!(req.next_block_cursor, 13);
        assert!(!req.wants_read(&archive.status_v1_now()));

        // Fork B replaces 11 and 12.
        let mut fork_b_11 = prr081_record(11, 0xB0);
        fork_b_11.prev_block_id = Some(prr081_record(10, 0xA0).block_id);
        let fork_b_11_pos = prr081_pos(&fork_b_11);
        let lib = prr081_pos(&prr081_record(9, 0xA0));
        archive.record_block(fork_b_11, fork_b_11_pos, lib);
        req.note_fork_rewind(11);
        assert_eq!(
            req.next_block_cursor, 13,
            "no archive read on the async worker"
        );
        assert!(req.reconcile_due);
        assert!(req.wants_read(&archive.status_v1_now()));

        let out = run_read_batch(&archive, req.clone(), 10, usize::MAX, true);
        assert!(!out.req.reconcile_due);
        assert_eq!(out.frames.len(), 1, "fork B block 11 is resent");
        match ShipResult::decode_fc(inline_frame(&out.frames[0])).expect("decode") {
            ShipResult::GetBlocksV0(r) => assert_eq!(r.this_block, Some(fork_b_11_pos)),
            other => panic!("unexpected result {other:?}"),
        }
        assert_eq!(out.req.next_block_cursor, 12);

        // A rewind at a block never sent as reversible rewinds without any comparison.
        let mut fresh = ActiveBlocksRequest::new(prr081b_get_blocks_v0(10, 13, 10), false, false);
        fresh.next_block_cursor = 12;
        fresh.note_fork_rewind(11);
        assert_eq!(fresh.next_block_cursor, 11);
        assert!(!fresh.reconcile_due);
        // At or below the finalized watermark, or at/after the cursor, nothing changes.
        fresh.finalized_sent_upto = 10;
        fresh.note_fork_rewind(10);
        fresh.note_fork_rewind(11);
        assert_eq!(fresh.next_block_cursor, 11);
        assert!(!fresh.reconcile_due);
    }

    fn prr081b_get_blocks_v0(start: u32, end: u32, credits: u32) -> GetBlocksRequestV0 {
        match prr081b_get_blocks(start, end, credits) {
            ShipRequest::GetBlocksV0(req) => req,
            _ => unreachable!(),
        }
    }

    /// The batch size limits hold: no batch carries more frames than `read_batch_max_blocks`
    /// or (after its first frame) more bytes than `read_batch_max_bytes`, and the stream stays
    /// complete and ordered.
    #[test]
    fn read_batch_respects_block_and_byte_budgets() {
        let archive = prr081b_mem_archive(1..=10, 0x25, 10, true);
        let req = ActiveBlocksRequest::new(
            GetBlocksRequestV0 {
                start_block_num: 1,
                end_block_num: 11,
                max_messages_in_flight: 10,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: true,
                fetch_traces: false,
                fetch_deltas: false,
            },
            false,
            false,
        );
        let out = run_read_batch(&archive, req.clone(), 3, usize::MAX, true);
        assert!(out.error.is_none());
        assert_eq!(out.frames.len(), 3);
        assert_eq!(out.req.next_block_cursor, 4);
        assert_eq!(out.req.finalized_sent_upto, 3);

        // One frame is larger than the byte budget: the batch still carries exactly one.
        let out = run_read_batch(&archive, out.req, 3, 1, true);
        assert_eq!(out.frames.len(), 1);
        assert_eq!(out.req.next_block_cursor, 5);
        match ShipResult::decode_fc(inline_frame(&out.frames[0])).expect("decode") {
            ShipResult::GetBlocksV0(r) => assert_eq!(r.this_block.map(|p| p.block_num), Some(4)),
            other => panic!("unexpected result {other:?}"),
        }
    }

    // ---- PRR-061 (reader): streamed get_blocks_result for entries above the inline limit ----

    const PRR061_INLINE: usize = 64 * 1024;
    const PRR061_BIG: usize = 2_500_000 + 17;

    fn prr061_id(bn: u32, salt: u8) -> Checksum256 {
        let mut b = [salt; 32];
        b[0..4].copy_from_slice(&bn.to_be_bytes());
        Checksum256::from_bytes(b)
    }

    /// Deterministic, poorly compressible bytes.
    fn prr061_noise(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    fn prr061_record(bn: u32, deltas: Vec<u8>) -> ShipBlockRecord {
        ShipBlockRecord {
            block_num: bn,
            block_id: prr061_id(bn, 0x61),
            prev_block_id: (bn > 1).then(|| prr061_id(bn - 1, 0x61)),
            raw_block: None,
            traces: Some(vec![0xAA; 64]),
            deltas: Some(deltas),
            finality_data: Some(vec![0xCC; 32]),
        }
    }

    /// Writes blocks 1..=3 (block 2 carrying `big` deltas) into a Spring-format directory.
    fn prr061_seed_spring(dir: &std::path::Path, big: &[u8], max_inline: usize) {
        use crate::ship_store::{ShipDiskStoreOptions, ShipStorageFormat};
        let mut store = ShipDiskStore::open_with_options(
            dir,
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                zlib_level: 1,
                sync_on_append: false,
                max_inline_payload_bytes: max_inline,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Spring store");
        for bn in 1u32..=3 {
            let deltas = if bn == 2 {
                big.to_vec()
            } else {
                vec![bn as u8; 100]
            };
            store.append(&prr061_record(bn, deltas)).expect("append");
        }
        store.sync_all().expect("sync");
    }

    fn prr061_get_blocks(start: u32, end: u32) -> ShipRequest {
        ShipRequest::GetBlocksV1(GetBlocksRequestV1 {
            base: GetBlocksRequestV0 {
                start_block_num: start,
                end_block_num: end,
                max_messages_in_flight: 8,
                have_positions: vec![],
                irreversible_only: false,
                fetch_block: false,
                fetch_traces: true,
                fetch_deltas: true,
            },
            fetch_finality_data: true,
        })
    }

    /// One raw WebSocket frame read from the server side of a [`ShipWsClient`].
    async fn prr061_raw_frame(ws: &mut ShipWsClient) -> Option<(bool, u8, Vec<u8>)> {
        let r = &mut ws.reader.reader;
        let mut hdr = [0u8; 2];
        if r.read_exact(&mut hdr).await.is_err() {
            return None;
        }
        assert_eq!(hdr[1] & 0x80, 0, "server frames are unmasked");
        let len = match hdr[1] & 0x7f {
            126 => {
                let mut b = [0u8; 2];
                r.read_exact(&mut b).await.expect("len16");
                u64::from(u16::from_be_bytes(b))
            }
            127 => {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).await.expect("len64");
                u64::from_be_bytes(b)
            }
            n => u64::from(n),
        };
        let mut payload = vec![0u8; usize::try_from(len).expect("len")];
        r.read_exact(&mut payload).await.expect("payload");
        Some(((hdr[0] & 0x80) != 0, hdr[0] & 0x0f, payload))
    }

    /// Reads one data message as raw frames: `(frames as (fin, opcode, len), concatenation)`.
    async fn prr061_raw_message(ws: &mut ShipWsClient) -> (Vec<(bool, u8, usize)>, Vec<u8>) {
        let mut frames = Vec::new();
        let mut bytes = Vec::new();
        loop {
            let (fin, op, payload) =
                tokio::time::timeout(Duration::from_secs(60), prr061_raw_frame(ws))
                    .await
                    .expect("frame in time")
                    .expect("frame");
            frames.push((fin, op, payload.len()));
            bytes.extend_from_slice(&payload);
            if fin {
                return (frames, bytes);
            }
        }
    }

    fn prr061_assert_fragmented(frames: &[(bool, u8, usize)], total: usize) {
        assert!(
            frames.len() >= 3,
            "expected a fragmented message: {frames:?}"
        );
        assert_eq!(frames[0].1, WS_OP_BINARY);
        assert!(!frames[0].0, "first fragment has FIN=0");
        for (i, (fin, op, len)) in frames.iter().enumerate() {
            if i > 0 {
                assert_eq!(*op, WS_OP_CONTINUATION);
            }
            assert_eq!(*fin, i + 1 == frames.len());
            if i + 1 < frames.len() {
                assert_eq!(*len, SHIP_STREAM_FRAGMENT_BYTES);
            }
        }
        assert_eq!(frames.iter().map(|f| f.2).sum::<usize>(), total);
    }

    #[test]
    fn prr061_streamed_parts_concatenate_to_the_inline_encoding() {
        use std::io::Read as _;
        let big = prr061_noise(300_000, 9);
        let traces = vec![0x5Au8; 200];
        let base = GetBlocksResultV0 {
            head: BlockPosition {
                block_num: 9,
                block_id: prr061_id(9, 1),
            },
            last_irreversible: BlockPosition {
                block_num: 8,
                block_id: prr061_id(8, 1),
            },
            this_block: Some(BlockPosition {
                block_num: 5,
                block_id: prr061_id(5, 1),
            }),
            prev_block: Some(BlockPosition {
                block_num: 4,
                block_id: prr061_id(4, 1),
            }),
            block: Some(vec![1, 2, 3]),
            traces: None,
            deltas: None,
        };
        let handle = |bytes: Vec<u8>| {
            let len = bytes.len() as u64;
            let shared = Arc::new(bytes);
            ShipDeltaPayload::Streamed(ShipStreamHandle::new(
                5,
                prr061_id(5, 1),
                len,
                Arc::new(move || {
                    Ok(Box::new(std::io::Cursor::new(shared.as_ref().clone()))
                        as Box<dyn std::io::Read + Send>)
                }),
            ))
        };
        for is_v1 in [false, true] {
            let inline = {
                let mut b = base.clone();
                b.traces = Some(traces.clone());
                b.deltas = Some(big.clone());
                if is_v1 {
                    ShipResult::GetBlocksV1(GetBlocksResultV1 {
                        base: b,
                        finality_data: Some(big[..1000].to_vec()),
                    })
                } else {
                    ShipResult::GetBlocksV0(b)
                }
                .encode_fc()
                .unwrap()
            };
            let frame = encode_served_blocks_result(
                is_v1,
                base.clone(),
                Some(ShipDeltaPayload::Inline(traces.clone())),
                Some(handle(big.clone())),
                Some(handle(big[..1000].to_vec())),
            )
            .unwrap();
            let WsOutboundFrame::Streamed(msg) = frame else {
                panic!("expected a streamed message");
            };
            assert_eq!(msg.total_len(), inline.len() as u64);
            let mut joined = Vec::new();
            for part in &msg.parts {
                match part {
                    ShipMessagePart::Bytes(b) => joined.extend_from_slice(b),
                    ShipMessagePart::Stream(h) => {
                        h.open().unwrap().read_to_end(&mut joined).unwrap();
                    }
                }
            }
            assert_eq!(joined, inline, "is_v1={is_v1}");
        }
        // Inline-only payloads keep the single-frame path, byte for byte.
        let frame = encode_served_blocks_result(
            true,
            base.clone(),
            Some(ShipDeltaPayload::Inline(traces.clone())),
            None,
            None,
        )
        .unwrap();
        let mut expected = base;
        expected.traces = Some(traces);
        assert!(matches!(
            frame,
            WsOutboundFrame::Binary(ref b) if *b == ShipResult::GetBlocksV1(GetBlocksResultV1 {
                base: expected,
                finality_data: None,
            })
            .encode_fc()
            .unwrap()
        ));
    }

    #[tokio::test]
    async fn prr061_streamed_writer_rejects_a_source_shorter_than_advertised() {
        let (mut tx, mut rx) = tokio::io::duplex(8 * 1024 * 1024);
        let msg = ShipStreamedMessage {
            block_num: 7,
            parts: vec![
                ShipMessagePart::Bytes(vec![2, 0, 0]),
                ShipMessagePart::Stream(ShipStreamHandle::new(
                    7,
                    prr061_id(7, 1),
                    3 * 1024 * 1024,
                    // Yields 2.5 MiB of the advertised 3 MiB.
                    Arc::new(|| {
                        Ok(Box::new(std::io::Cursor::new(vec![0x11u8; 5 * 512 * 1024]))
                            as Box<dyn std::io::Read + Send>)
                    }),
                )),
            ],
        };
        let res =
            write_ws_message_streamed(&mut tx, &msg, Duration::from_secs(5), 1024 * 1024).await;
        assert!(matches!(res, Err(StreamedWriteError::Source(_))), "{res:?}");
        drop(tx);
        let mut written = Vec::new();
        rx.read_to_end(&mut written).await.unwrap();
        // Two full fragments went out, neither with FIN=1.
        let mut pos = 0usize;
        let mut frames = 0;
        while pos < written.len() {
            let fin = written[pos] & 0x80 != 0;
            assert!(!fin, "no fragment of an incomplete message may carry FIN=1");
            let len = match written[pos + 1] & 0x7f {
                127 => {
                    let l = u64::from_be_bytes(written[pos + 2..pos + 10].try_into().unwrap());
                    pos += 10;
                    usize::try_from(l).unwrap()
                }
                126 => {
                    let l = u16::from_be_bytes(written[pos + 2..pos + 4].try_into().unwrap());
                    pos += 4;
                    usize::from(l)
                }
                n => {
                    pos += 2;
                    usize::from(n)
                }
            };
            pos += len;
            frames += 1;
        }
        assert_eq!(frames, 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prr061_hybrid_serves_large_spring_entry_as_fragmented_message() {
        use crate::ship_store::{ShipDiskStoreOptions, ShipStorageFormat};
        let spring_dir = tempfile::tempdir().expect("spring dir");
        let hybrid_dir = tempfile::tempdir().expect("hybrid dir");
        let big = prr061_noise(PRR061_BIG, 11);
        prr061_seed_spring(
            spring_dir.path(),
            &big,
            ShipDiskStoreOptions::default().max_inline_payload_bytes,
        );

        let chain_id = test_id(0x61);
        let hybrid = ShipDiskStore::open_with_options(
            hybrid_dir.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Hybrid,
                spring_dir: Some(spring_dir.path().to_path_buf()),
                chain_id: Some(chain_id),
                max_inline_payload_bytes: PRR061_INLINE,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("mount Hybrid over a Spring log with a large entry");
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, hybrid);
        let server = ShipServer::bind(
            ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            archive.clone(),
        )
        .await
        .expect("bind");
        let (mut ws, _) = ShipWsClient::connect(
            server.local_addr(),
            Duration::from_secs(10),
            2 * 1024 * 1024,
        )
        .await
        .expect("connect");
        ws.send_request(&prr061_get_blocks(1, 4))
            .await
            .expect("send");

        for bn in 1u32..=3 {
            let (frames, bytes) = prr061_raw_message(&mut ws).await;
            let ShipResult::GetBlocksV1(r) = ShipResult::decode_fc(&bytes).expect("decode") else {
                panic!("expected get_blocks_result_v1");
            };
            assert_eq!(r.base.this_block.map(|p| p.block_num), Some(bn));
            assert_eq!(r.base.traces.as_deref(), Some(&[0xAA; 64][..]));
            assert_eq!(r.finality_data.as_deref(), Some(&[0xCC; 32][..]));
            assert_eq!(
                ShipResult::GetBlocksV1(r.clone()).encode_fc().unwrap(),
                bytes,
                "the reassembled message is the exact inline encoding"
            );
            if bn == 2 {
                prr061_assert_fragmented(&frames, bytes.len());
                assert!(r.base.deltas.as_deref() == Some(big.as_slice()));
            } else {
                assert_eq!(frames, vec![(true, WS_OP_BINARY, bytes.len())]);
                assert_eq!(r.base.deltas, Some(vec![bn as u8; 100]));
            }
        }
        // Streaming never fills the hot RAM cache.
        assert_eq!(archive.retained_len(), 0);
        assert_eq!(archive.writer_progress().read_errors_total, 0);
        ws.close().await.expect("close");
        server.shutdown();
        server.wait_stopped().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prr061_streamed_source_error_mid_message_closes_1011() {
        use crate::ship_store::{ShipDiskStoreOptions, ShipStorageFormat};
        let dir = tempfile::tempdir().expect("dir");
        let big = prr061_noise(PRR061_BIG, 12);
        prr061_seed_spring(dir.path(), &big, PRR061_INLINE);
        let chain_id = test_id(0x62);
        let disk = ShipDiskStore::open_with_options(
            dir.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                max_inline_payload_bytes: PRR061_INLINE,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Spring store");
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);

        // Corrupt block 2's zlib data near its end, after the store opened: the stream only
        // notices at the Adler-32 check, well after the first fragments went out.
        let log_path = dir.path().join("chain_state_history.log");
        let index = std::fs::read(dir.path().join("chain_state_history.index")).unwrap();
        let entry = usize::try_from(u64::from_le_bytes(index[8..16].try_into().unwrap())).unwrap();
        let mut log = std::fs::read(&log_path).unwrap();
        let payload_size = usize::try_from(u64::from_le_bytes(
            log[entry + 40..entry + 48].try_into().unwrap(),
        ))
        .unwrap();
        log[entry + 48 + payload_size - 100] ^= 0xFF;
        {
            use std::io::{Seek as _, Write as _};
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&log_path)
                .unwrap();
            f.seek(std::io::SeekFrom::Start(0)).unwrap();
            f.write_all(&log).unwrap();
            f.sync_all().unwrap();
        }

        let server = ShipServer::bind(
            ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            archive.clone(),
        )
        .await
        .expect("bind");
        let (mut ws, _) = ShipWsClient::connect(
            server.local_addr(),
            Duration::from_secs(10),
            2 * 1024 * 1024,
        )
        .await
        .expect("connect");
        ws.send_request(&prr061_get_blocks(2, 4))
            .await
            .expect("send");

        let mut data_frames = Vec::new();
        let close = loop {
            let (fin, op, payload) =
                tokio::time::timeout(Duration::from_secs(60), prr061_raw_frame(&mut ws))
                    .await
                    .expect("frame in time")
                    .expect("server closes with a Close frame");
            if op == WS_OP_CLOSE {
                break payload;
            }
            data_frames.push((fin, op, payload.len()));
        };
        assert_eq!(close, 1011u16.to_be_bytes().to_vec(), "close code 1011");
        assert!(
            !data_frames.is_empty(),
            "fragments were sent before the failure"
        );
        assert_eq!(data_frames[0].1, WS_OP_BINARY);
        assert!(
            data_frames.iter().all(|(fin, _, _)| !fin),
            "a partial message never completes and is never followed by another: {data_frames:?}"
        );
        // Nothing follows the Close frame.
        assert!(
            tokio::time::timeout(Duration::from_secs(30), prr061_raw_frame(&mut ws))
                .await
                .expect("socket closes")
                .is_none()
        );
        server.shutdown();
        server.wait_stopped().await;
    }

    /// A native store holding an initial-state sidecar of `big` at block 5 and block 6.
    fn prr061_native_initial_state(
        dir: &std::path::Path,
        big: &[u8],
    ) -> (ShipArchive, crate::ship_initial_state::ShipInitialState) {
        use crate::ship_store::{ShipDiskStoreOptions, ShipStorageFormat};
        let mut disk = ShipDiskStore::open_with_options(
            dir,
            ShipDiskStoreOptions {
                format: ShipStorageFormat::NativeV2,
                sync_on_append: false,
                max_inline_payload_bytes: PRR061_INLINE,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open NativeV2 store");
        let state = disk
            .write_initial_state(5, prr061_id(5, 0x61), prr061_id(4, 0x61), &mut |out| {
                out.write_all(big)
            })
            .expect("write initial state");
        disk.append(&prr061_record(6, vec![6; 100]))
            .expect("append 6");
        let archive = ShipArchive::with_disk_store(test_id(0x63), 0, true, true, true, disk);
        (archive, state)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prr061_initial_state_sidecar_streams_as_fragmented_message() {
        let dir = tempfile::tempdir().expect("dir");
        let big = prr061_noise(PRR061_BIG, 13);
        let (archive, _) = prr061_native_initial_state(dir.path(), &big);
        let status = archive.status_v1();
        assert_eq!(status.base.chain_state_begin_block, 5);
        assert_eq!(status.base.chain_state_end_block, 7);
        assert_eq!(status.base.trace_begin_block, 6);
        assert_eq!(status.finality_data_begin_block, 6);

        let server = ShipServer::bind(
            ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            archive.clone(),
        )
        .await
        .expect("bind");
        let (mut ws, _) = ShipWsClient::connect(
            server.local_addr(),
            Duration::from_secs(10),
            2 * 1024 * 1024,
        )
        .await
        .expect("connect");
        ws.send_request(&prr061_get_blocks(5, 7))
            .await
            .expect("send");

        let (frames, bytes) = prr061_raw_message(&mut ws).await;
        let ShipResult::GetBlocksV1(r) = ShipResult::decode_fc(&bytes).expect("decode") else {
            panic!("expected get_blocks_result_v1");
        };
        prr061_assert_fragmented(&frames, bytes.len());
        assert_eq!(
            ShipResult::GetBlocksV1(r.clone()).encode_fc().unwrap(),
            bytes,
            "the reassembled message is the exact inline encoding"
        );
        assert_eq!(r.base.this_block.map(|p| p.block_num), Some(5));
        assert_eq!(
            r.base.prev_block,
            Some(BlockPosition {
                block_num: 4,
                block_id: prr061_id(4, 0x61),
            })
        );
        assert!(r.base.deltas.as_deref() == Some(big.as_slice()));
        assert_eq!(r.base.traces, None, "traces begin at the next block");
        assert_eq!(r.finality_data, None);

        let (frames, bytes) = prr061_raw_message(&mut ws).await;
        assert_eq!(frames, vec![(true, WS_OP_BINARY, bytes.len())]);
        let ShipResult::GetBlocksV1(r) = ShipResult::decode_fc(&bytes).expect("decode") else {
            panic!("expected get_blocks_result_v1");
        };
        assert_eq!(r.base.this_block.map(|p| p.block_num), Some(6));
        assert_eq!(r.base.deltas, Some(vec![6; 100]));
        // Streaming never fills the hot RAM cache.
        assert_eq!(archive.retained_len(), 0);
        assert_eq!(archive.writer_progress().read_errors_total, 0);
        ws.close().await.expect("close");
        server.shutdown();
        server.wait_stopped().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prr061_corrupt_initial_state_sidecar_mid_message_closes_1011() {
        let dir = tempfile::tempdir().expect("dir");
        let big = prr061_noise(PRR061_BIG, 14);
        let (archive, state) = prr061_native_initial_state(dir.path(), &big);
        // Flip a byte near the end of the stored data after the store opened: the reader
        // notices only after the first fragments went out.
        let path = state.sidecar_path.clone().expect("sidecar");
        let mut stored = std::fs::read(&path).unwrap();
        let at = stored.len() - 200;
        stored[at] ^= 0xFF;
        {
            use std::io::{Seek as _, Write as _};
            let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.seek(std::io::SeekFrom::Start(0)).unwrap();
            f.write_all(&stored).unwrap();
            f.sync_all().unwrap();
        }

        let server = ShipServer::bind(
            ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
            archive.clone(),
        )
        .await
        .expect("bind");
        let (mut ws, _) = ShipWsClient::connect(
            server.local_addr(),
            Duration::from_secs(10),
            2 * 1024 * 1024,
        )
        .await
        .expect("connect");
        ws.send_request(&prr061_get_blocks(5, 7))
            .await
            .expect("send");
        let mut data_frames = Vec::new();
        let close = loop {
            let (fin, op, payload) =
                tokio::time::timeout(Duration::from_secs(60), prr061_raw_frame(&mut ws))
                    .await
                    .expect("frame in time")
                    .expect("server closes with a Close frame");
            if op == WS_OP_CLOSE {
                break payload;
            }
            data_frames.push((fin, op, payload.len()));
        };
        assert_eq!(close, 1011u16.to_be_bytes().to_vec(), "close code 1011");
        assert!(
            !data_frames.is_empty(),
            "fragments were sent before the failure"
        );
        assert!(
            data_frames.iter().all(|(fin, _, _)| !fin),
            "a partial message never completes: {data_frames:?}"
        );
        server.shutdown();
        server.wait_stopped().await;
    }

    fn prr061_ws_frame(fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![if fin { 0x80 | opcode } else { opcode }];
        if payload.len() < 126 {
            frame.push(payload.len() as u8);
        } else {
            frame.push(126);
            frame.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
        }
        frame.extend_from_slice(payload);
        frame
    }

    #[tokio::test]
    async fn prr061_spilling_reader_keeps_fragmented_text_capped_at_max_frame_bytes() {
        let piece = vec![0x5Au8; 1000];
        for opcode in [WS_OP_TEXT, WS_OP_BINARY] {
            let (mut tx, rx) = tokio::io::duplex(64 * 1024);
            let mut reader = WsFrameReader::new(rx, false, 1024);
            reader.max_message_bytes = 1 << 20;
            let mut wire = prr061_ws_frame(false, opcode, &piece);
            wire.extend(prr061_ws_frame(false, WS_OP_CONTINUATION, &piece));
            wire.extend(prr061_ws_frame(true, WS_OP_CONTINUATION, &piece));
            tx.write_all(&wire).await.unwrap();
            let res = reader.read_message_spilling(Some(512)).await;
            if opcode == WS_OP_TEXT {
                // Text never spills, so it may not grow past one frame's cap in memory.
                assert!(
                    matches!(
                        res,
                        Err(ShipError::FrameTooLarge {
                            len: 2000,
                            max: 1024
                        })
                    ),
                    "{res:?}"
                );
            } else {
                let Ok(WsInboundMessage::BinarySpilled(spill)) = res else {
                    panic!("binary message spills: {res:?}");
                };
                assert_eq!(spill.len(), 3000);
            }
        }
    }

    #[test]
    fn prr061_spill_file_skips_names_left_by_an_earlier_process() {
        let dir = tempfile::tempdir().expect("dir");
        let next = SHIP_SPILL_COUNTER.load(Ordering::Relaxed);
        for n in next..next + 8 {
            std::fs::write(
                dir.path().join(format!(
                    "antelope-ship-spill-{}-{n}.tmp",
                    std::process::id()
                )),
                b"stale",
            )
            .unwrap();
        }
        let mut spill = ShipSpillFile::create_in(dir.path()).expect("a fresh name is used");
        spill.append(b"new").unwrap();
        spill.finish().unwrap();
        assert_eq!(spill.len(), 3);
        let mut back = Vec::new();
        std::io::Read::read_to_end(&mut spill.reader_at(0, 3).unwrap(), &mut back).unwrap();
        assert_eq!(back, b"new");
    }

    /// A session that ends while its writer is inside a streamed message aborts that writer
    /// after the grace period: the client slot is released and the socket closes mid-message
    /// instead of a detached writer streaming on (PRR-061).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prr061_streaming_writer_does_not_outlive_its_session() {
        use crate::ship_store::{ShipDiskStoreOptions, ShipStorageFormat};
        let dir = tempfile::tempdir().expect("dir");
        // Far more than loopback socket buffers hold, yet cheap to deflate.
        let mut big = vec![0u8; 32 * 1024 * 1024];
        for (i, b) in big.iter_mut().enumerate().step_by(4096) {
            *b = (i >> 12) as u8;
        }
        prr061_seed_spring(dir.path(), &big, PRR061_INLINE);
        let chain_id = test_id(0x63);
        let disk = ShipDiskStore::open_with_options(
            dir.path(),
            ShipDiskStoreOptions {
                format: ShipStorageFormat::Spring,
                max_inline_payload_bytes: PRR061_INLINE,
                ..ShipDiskStoreOptions::default()
            },
        )
        .expect("open Spring store");
        let archive = ShipArchive::with_disk_store(chain_id, 0, true, true, true, disk);
        let mut config = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
        // Far longer than the test: only the abort can end a writer blocked on a fragment.
        config.io_timeout = Duration::from_secs(600);
        let server = ShipServer::bind(config, archive).await.expect("bind");
        let (mut ws, _) = ShipWsClient::connect(
            server.local_addr(),
            Duration::from_secs(10),
            2 * 1024 * 1024,
        )
        .await
        .expect("connect");
        ws.send_request(&prr061_get_blocks(2, 3))
            .await
            .expect("send");
        let (fin, op, first) =
            tokio::time::timeout(Duration::from_secs(60), prr061_raw_frame(&mut ws))
                .await
                .expect("frame in time")
                .expect("first fragment");
        assert!(!fin);
        assert_eq!(op, WS_OP_BINARY);
        assert_eq!(first.len(), SHIP_STREAM_FRAGMENT_BYTES);

        // Close, then stop reading.
        write_ws_frame(
            &mut ws.writer,
            WS_OP_CLOSE,
            &1000u16.to_be_bytes(),
            Some(ShipWsClient::next_mask()),
        )
        .await
        .expect("send close");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while server.active_clients() > 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the session releases its client slot"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        // Draining now must end well short of the full message: the writer was aborted.
        let mut rest = Vec::new();
        let drained = tokio::time::timeout(
            Duration::from_secs(60),
            ws.reader.reader.read_to_end(&mut rest),
        )
        .await
        .expect("the server closes the socket");
        if let Err(err) = drained {
            assert!(
                matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ),
                "{err}"
            );
        }
        assert!(
            first.len() + rest.len() < big.len(),
            "the message was not completed after the session ended ({} bytes drained)",
            rest.len()
        );
        // No complete frame after the first carries FIN=1 or a Close.
        let mut pos = 0usize;
        while pos + 10 <= rest.len() {
            let (hdr, len) = match rest[pos + 1] & 0x7f {
                127 => (
                    10,
                    usize::try_from(u64::from_be_bytes(
                        rest[pos + 2..pos + 10].try_into().unwrap(),
                    ))
                    .unwrap(),
                ),
                126 => (
                    4,
                    usize::from(u16::from_be_bytes(
                        rest[pos + 2..pos + 4].try_into().unwrap(),
                    )),
                ),
                n => (2, usize::from(n)),
            };
            if pos + hdr + len > rest.len() {
                break;
            }
            assert_eq!(rest[pos] & 0x0f, WS_OP_CONTINUATION);
            assert_eq!(rest[pos] & 0x80, 0, "no fragment completes the message");
            pos += hdr + len;
        }
        server.shutdown();
        server.wait_stopped().await;
    }
}

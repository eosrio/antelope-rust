//! Layer 5 library modules for `antelope-node` (Antelope P2P `net_plugin` client & server,
//! crash-safe block log & fork-DB store, streaming Spring v8 snapshot bootstrap, off-thread
//! HTTP/1.1 `chain_api_plugin` server, RFC 6455 SHiP v1 WebSocket server, single-writer full
//! node runtime, auxiliary HTTP RPC block client, Savanna light-client, replay CLI, and live
//! tip shadowing harness).

mod abi_codec;
pub mod account_query_index;
pub mod account_system_rows;
pub mod api_queue;
mod block_gate;
pub mod block_log;
pub mod block_log_spring;
pub mod bootstrap;
pub mod bp_peering;
pub mod config;
pub mod deep_api;
pub mod exec_stack;
mod finalizer_worker;
pub mod genesis;
mod genesis_replay;
pub use genesis_replay::{ShipBackfillOptions, backfill_ship};
pub mod ha_mesh;
pub mod http_api;
pub mod light_client;
pub mod light_stream;
pub mod light_webtransport;
pub mod logging;
pub mod manifest;
pub mod monitor;
pub mod node_runtime;
pub mod p2p;
pub mod p2p_admission;
pub mod p2p_server;
pub mod pq_tls;
pub mod producer;
pub mod read_view;
pub mod repack;
pub mod replay;
pub mod reversible_wal;
pub mod rpc;
pub mod segment_catalog;
pub mod shadow;
pub mod ship_diff;
pub mod ship_initial_state;
pub mod ship_server;
pub mod ship_store;
pub mod ship_store_spring;
pub mod ship_traces;
pub mod snapshot_import_marker;
pub mod tail_recovery;
pub mod topology;
pub mod trx_time_limits;
mod vote_processor;
pub mod wormwire;
pub mod zstd_segment;

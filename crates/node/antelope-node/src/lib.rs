//! Layer 5 library modules for `antelope-node` (Antelope P2P `net_plugin` client,
//! streaming Spring v8 snapshot bootstrap, auxiliary HTTP RPC block client,
//! Phase 1 Savanna finality light-client driver, and Phase 2 validating-node
//! snapshot-forward replay CLI with Layer 4 SHiP & Layer 5 snapshot oracles).

pub mod bootstrap;
pub mod light_client;
pub mod p2p;
pub mod replay;
pub mod rpc;

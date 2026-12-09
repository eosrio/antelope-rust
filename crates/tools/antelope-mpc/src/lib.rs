//! # antelope-mpc
//!
//! MIT-licensed, zero-`unsafe`, zero-NEAR-dependency companion threshold MPC / Chain Signatures
//! engine for Antelope Savanna chains (Option A of `docs/research/near-mpc-integration.md`).
//!
//! | Module | Purpose |
//! | --- | --- |
//! | [`kdf`] | Chain-ID-bound, caller-isolated SHA3-256 tweak / `app_id` derivation + child keys |
//! | [`dkg`] | Shamir/Feldman split, 2-round Pedersen DKG, proactive refresh, dynamic resharing |
//! | [`ecdsa_threshold`] | Domain 0: presignature-free 3-round `t-of-n` secp256k1 ECDSA (Beaver triples) |
//! | [`frost_ed25519`] | Domain 1: RFC 9591 FROST(Ed25519, SHA-512) 2-round `t-of-n` signing |
//! | [`ckd_bls`] | Domain 2: 1-round BLS12-381 publicly verifiable confidential key derivation |
//! | [`frost_bip340`] | Domain 3: Bitcoin Taproot BIP-340 Schnorr / FROST (`secp256k1`) + BIP-341 TapTweak |
//! | [`observer`] | `SavannaActionProof`-verified light-client observer for `mpc.signer::sign` |
//! | [`devnet`] | Deterministic in-process Savanna chain (real BLS QCs) used by tests and demos |
//! | [`service`] | In-process `MpcCoordinator` and HTTP+JSON status / signature fetch service |
//! | [`cross_chain`] | Ethereum EIP-55/EIP-1559, Solana Base58, and Bitcoin Taproot Bech32m builders |
//! | [`keystore`] | Authenticated `ChaCha20-Poly1305` encrypted per-node key-share vault |
//! | [`peer_transport`] | Mutually authenticated forward-secret encrypted peer TCP (`AMPC02` hybrid PQ / `AMPC01`) |
//! | [`net_node`] | Multi-process networked MPC committee node (`dkg`/`refresh`/`reshare`/`OT`/`sign`) |
//! | [`relayer`] | Reference relayer polling `mpc.signer::requests` and pushing `mpc.signer::respond` |

pub mod ckd_bls;
pub mod cross_chain;
pub mod curve;
pub mod devnet;
pub mod dkg;
pub mod ecdsa_threshold;
pub mod error;
pub mod frost_bip340;
pub mod frost_ed25519;
pub mod kdf;
pub mod keystore;
pub mod net_node;
pub mod observer;
pub mod peer_transport;
pub mod relayer;
pub mod service;

pub use curve::{Bls12381G2, CurveKind, Ed25519, MpcCurve, Secp256k1, lagrange_at_zero};
pub use error::{MpcError, MpcResult};
pub use observer::{PqSavannaMpcObserver, SavannaMpcObserver};

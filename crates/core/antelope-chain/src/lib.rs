//! Antelope chain controller trait, Spring's 23 builtin protocol features, and
//! Savanna-aware block application outcomes.
//!
//! Layer 4 crate sitting above Layer 1 (`antelope-primitives`, `antelope-crypto`),
//! Layer 2 (`antelope-state`, `antelope-snapshot`), and Layer 4 peer (`antelope-finality`).

pub mod controller;
pub mod features;

pub use controller::{BlockApplyOutcome, ChainController, ChainError, HeadState};
pub use features::{FeatureError, FeatureSet, ProtocolFeature, RESERVED_PRIVATE_FORK_FEATURE_ID};

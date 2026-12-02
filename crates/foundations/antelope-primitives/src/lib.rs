//! Core Antelope consensus primitive types, parameterized chain specifications,
//! and `fc::raw` binary serialization traits.
//!
//! All timing and chain-identity parameters are data-driven via [`ChainSpec`]
//! and [`TimingSpec`] rather than compiled-in constants, allowing the same
//! binaries to serve 500ms Savanna chains (Vaulta, Telos, Jungle4) and
//! custom-interval forks (such as Alcor's 200ms / 30-block-round spec).

pub mod checksum;
pub mod codec;
pub mod name;
pub mod spec;
pub mod time;

pub use checksum::{Checksum256, ChecksumError};
pub use codec::{CodecError, FcDecode, FcEncode, FcReader, FcWriter, MAX_SIZE_OF_BYTE_ARRAYS};
pub use name::{Name, NameError};
pub use spec::{ChainSpec, ForkExtensions, IdentitySpec, NetworkSpec, SpecError};
pub use time::{BlockSlot, TimeError, TimingSpec};

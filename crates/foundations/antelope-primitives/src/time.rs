//! Parameterized block-slot and timestamp arithmetic (`block_timestamp_type`).
//!
//! Unlike Spring C++ (`config::block_interval_ms = 500`, `block_timestamp_epoch = 946684800000`),
//! [`BlockSlot`] carries only the raw wire `u32` slot number, while [`TimingSpec`]
//! supplies chain-specific `block_interval_ms`, `epoch_ms`, and `blocks_per_round`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned by [`TimingSpec`] validation or slot/timestamp conversion.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TimeError {
    /// Block interval must be strictly positive.
    #[error("block_interval_ms must be > 0")]
    ZeroBlockInterval,
    /// Blocks per round must be strictly positive.
    #[error("blocks_per_round must be > 0")]
    ZeroBlocksPerRound,
    /// Timestamp precedes the chain epoch.
    #[error("timestamp {timestamp_ms}ms precedes chain epoch {epoch_ms}ms")]
    BeforeEpoch {
        /// Input timestamp in milliseconds since Unix epoch.
        timestamp_ms: i64,
        /// Chain epoch in milliseconds since Unix epoch.
        epoch_ms: i64,
    },
    /// Arithmetic overflow during slot/timestamp conversion.
    #[error("slot/timestamp arithmetic overflow")]
    Overflow,
}

/// Raw wire representation of an Antelope `block_timestamp_type` (`u32` slot index).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct BlockSlot(pub u32);

impl BlockSlot {
    /// Slot zero (exact chain epoch).
    pub const ZERO: Self = Self(0);

    /// Constructs a [`BlockSlot`] from a raw `u32`.
    #[must_use]
    pub const fn new(slot: u32) -> Self {
        Self(slot)
    }

    /// Returns the raw `u32` slot number.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Returns the next consecutive block slot, returning [`TimeError::Overflow`] on `u32::MAX`.
    pub const fn next(self) -> Result<Self, TimeError> {
        match self.0.checked_add(1) {
            Some(next) => Ok(Self(next)),
            None => Err(TimeError::Overflow),
        }
    }
}

/// Data-driven chain timing parameters loaded from `specs/*.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TimingSpec {
    /// Duration of one block slot in milliseconds (e.g. `500` on Vaulta/Telos, `200` on Alcor).
    pub block_interval_ms: u64,
    /// Chain block-timestamp epoch in milliseconds since Unix epoch
    /// (e.g. `946_684_800_000` for `2000-01-01T00:00:00.000Z`,
    /// `1_735_689_600_000` for `2025-01-01T00:00:00.000Z`).
    pub epoch_ms: i64,
    /// Consecutive slots per producer/proposer round (`12` standard, `30` on Alcor).
    pub blocks_per_round: u32,
}

impl TimingSpec {
    /// Standard 500ms Antelope timing (Vaulta, Telos, Jungle4):
    /// epoch `2000-01-01T00:00:00.000Z`, 12 blocks/round.
    pub const ANTELOPE_500MS: Self = Self {
        block_interval_ms: 500,
        epoch_ms: 946_684_800_000,
        blocks_per_round: 12,
    };

    /// Alcor 200ms fork timing: epoch `2025-01-01T00:00:00.000Z`, 30 blocks/round.
    pub const ALCOR_200MS: Self = Self {
        block_interval_ms: 200,
        epoch_ms: 1_735_689_600_000,
        blocks_per_round: 30,
    };

    /// Validates that timing parameters are well-formed.
    pub const fn validate(&self) -> Result<(), TimeError> {
        if self.block_interval_ms == 0 {
            return Err(TimeError::ZeroBlockInterval);
        }
        if self.blocks_per_round == 0 {
            return Err(TimeError::ZeroBlocksPerRound);
        }
        Ok(())
    }

    /// Converts a [`BlockSlot`] to milliseconds since the Unix epoch.
    pub fn slot_to_timestamp_ms(&self, slot: BlockSlot) -> Result<i64, TimeError> {
        self.validate()?;
        let interval_i64 =
            i64::try_from(self.block_interval_ms).map_err(|_| TimeError::Overflow)?;
        let delta = i64::from(slot.0)
            .checked_mul(interval_i64)
            .ok_or(TimeError::Overflow)?;
        self.epoch_ms.checked_add(delta).ok_or(TimeError::Overflow)
    }

    /// Converts a [`BlockSlot`] to microseconds since the Unix epoch
    /// (matching WASM `current_time()` semantics).
    pub fn slot_to_timestamp_us(&self, slot: BlockSlot) -> Result<i64, TimeError> {
        let ms = self.slot_to_timestamp_ms(slot)?;
        ms.checked_mul(1_000).ok_or(TimeError::Overflow)
    }

    /// Floors a Unix timestamp in milliseconds to its corresponding [`BlockSlot`].
    pub fn timestamp_ms_to_slot(&self, timestamp_ms: i64) -> Result<BlockSlot, TimeError> {
        self.validate()?;
        if timestamp_ms < self.epoch_ms {
            return Err(TimeError::BeforeEpoch {
                timestamp_ms,
                epoch_ms: self.epoch_ms,
            });
        }
        let delta_ms =
            u64::try_from(timestamp_ms - self.epoch_ms).map_err(|_| TimeError::Overflow)?;
        let slot_u64 = delta_ms / self.block_interval_ms;
        let slot = u32::try_from(slot_u64).map_err(|_| TimeError::Overflow)?;
        Ok(BlockSlot(slot))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_conversion_500ms_antelope_spec() {
        let spec = TimingSpec::ANTELOPE_500MS;
        assert_eq!(
            spec.slot_to_timestamp_ms(BlockSlot(0)).expect("slot 0"),
            946_684_800_000
        );
        assert_eq!(
            spec.slot_to_timestamp_ms(BlockSlot(1)).expect("slot 1"),
            946_684_800_500
        );
        assert_eq!(
            spec.slot_to_timestamp_us(BlockSlot(2)).expect("slot 2 us"),
            946_684_801_000_000
        );
        // 1_000_000 slots = 500_000 seconds after 2000-01-01T00:00:00Z.
        let slot = BlockSlot(1_000_000);
        let ts = spec.slot_to_timestamp_ms(slot).expect("slot 1M");
        assert_eq!(ts, 946_684_800_000 + 500_000_000);
        assert_eq!(spec.timestamp_ms_to_slot(ts).expect("exact"), slot);
        // Mid-slot floor rounding: +499ms stays in same slot, +500ms advances.
        assert_eq!(spec.timestamp_ms_to_slot(ts + 499).expect("floor"), slot);
        assert_eq!(
            spec.timestamp_ms_to_slot(ts + 500).expect("next"),
            slot.next().expect("next")
        );
    }

    #[test]
    fn slot_conversion_200ms_alcor_spec() {
        let spec = TimingSpec::ALCOR_200MS;
        assert_eq!(spec.blocks_per_round, 30);
        assert_eq!(
            spec.slot_to_timestamp_ms(BlockSlot(0)).expect("slot 0"),
            1_735_689_600_000
        );
        assert_eq!(
            spec.slot_to_timestamp_ms(BlockSlot(5))
                .expect("slot 5 = +1s"),
            1_735_689_601_000
        );
        assert_eq!(
            spec.slot_to_timestamp_us(BlockSlot(5)).expect("slot 5 us"),
            1_735_689_601_000_000
        );
        // Mid-slot floor at 200ms cadence: +199ms stays in slot 5, +200ms enters slot 6.
        assert_eq!(
            spec.timestamp_ms_to_slot(1_735_689_601_199).expect("floor"),
            BlockSlot(5)
        );
        assert_eq!(
            spec.timestamp_ms_to_slot(1_735_689_601_200)
                .expect("advance"),
            BlockSlot(6)
        );
        // Timestamps before Alcor's 2025 epoch fail cleanly.
        assert!(matches!(
            spec.timestamp_ms_to_slot(946_684_800_000),
            Err(TimeError::BeforeEpoch { .. })
        ));
    }

    #[test]
    fn rejects_invalid_timing_specs() {
        let bad_interval = TimingSpec {
            block_interval_ms: 0,
            epoch_ms: 0,
            blocks_per_round: 12,
        };
        assert_eq!(bad_interval.validate(), Err(TimeError::ZeroBlockInterval));

        let bad_round = TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 0,
            blocks_per_round: 0,
        };
        assert_eq!(bad_round.validate(), Err(TimeError::ZeroBlocksPerRound));
    }
}

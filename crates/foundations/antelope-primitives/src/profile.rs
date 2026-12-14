//! The selected profile determines the type before any wire bytes are parsed.
//! Only operations shared by the two formats live here. In particular, no
//! `FcDecode` implementation can guess a profile from an input buffer.

use crate::sysio::{SysioHeader, SysioSignedBlock};
use crate::{
    BlockHeader, ChainSpec, Checksum256, CodecError, FcDecode, FcEncode, FcWriter, ProtocolProfile,
    SignedBlock,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedHeader {
    Spring(BlockHeader),
    Sysio(SysioHeader),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedBlock {
    Spring(SignedBlock),
    Sysio(SysioSignedBlock),
}

impl ChainSpec {
    /// Read exactly an unsigned header, not a signed block prefix.
    pub fn decode_header(&self, bytes: &[u8]) -> Result<DecodedHeader, CodecError> {
        match self.extensions.profile {
            ProtocolProfile::Spring | ProtocolProfile::UltraV1 => {
                BlockHeader::from_fc_bytes_exact(bytes, "Spring header").map(DecodedHeader::Spring)
            }
            ProtocolProfile::WireSysioV1 => {
                SysioHeader::from_fc_bytes_exact(bytes, "sysio header").map(DecodedHeader::Sysio)
            }
        }
    }

    /// Structural decoding only. The caller must authenticate the producer,
    /// verify the receipt root and validate finality against trusted parent state.
    pub fn decode_signed_block(&self, bytes: &[u8]) -> Result<DecodedBlock, CodecError> {
        match self.extensions.profile {
            ProtocolProfile::Spring | ProtocolProfile::UltraV1 => {
                SignedBlock::from_fc_bytes_exact(bytes, "Spring signed block")
                    .map(DecodedBlock::Spring)
            }
            ProtocolProfile::WireSysioV1 => {
                SysioSignedBlock::from_fc_bytes_exact(bytes, "sysio signed block")
                    .map(DecodedBlock::Sysio)
            }
        }
    }
}

impl FcEncode for DecodedHeader {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::Spring(h) => h.fc_encode(w),
            Self::Sysio(h) => h.fc_encode(w),
        }
    }
}

impl FcEncode for DecodedBlock {
    fn fc_encode(&self, w: &mut FcWriter) -> Result<(), CodecError> {
        match self {
            Self::Spring(b) => b.fc_encode(w),
            Self::Sysio(b) => b.fc_encode(w),
        }
    }
}

impl DecodedBlock {
    #[must_use]
    pub const fn block_num(&self) -> u32 {
        match self {
            Self::Spring(b) => b.block_num(),
            Self::Sysio(b) => b.header.block_num(),
        }
    }
    pub fn block_id(&self) -> Result<Checksum256, CodecError> {
        match self {
            Self::Spring(b) => b.block_id(),
            Self::Sysio(b) => b.block_id(),
        }
    }
    #[must_use]
    pub fn transaction_count(&self) -> usize {
        match self {
            Self::Spring(b) => b.transactions.len(),
            Self::Sysio(b) => b.transactions.len(),
        }
    }
    #[must_use]
    pub const fn transaction_mroot(&self) -> Checksum256 {
        match self {
            Self::Spring(b) => b.signed_header.header.transaction_mroot,
            Self::Sysio(b) => b.header.transaction_mroot,
        }
    }
    pub fn verify_transaction_mroot(&self) -> Result<(), CodecError> {
        let actual = match self {
            Self::Spring(b) => b.compute_transaction_mroot()?,
            Self::Sysio(b) => b.compute_transaction_mroot()?,
        };
        if actual != self.transaction_mroot() {
            return Err(CodecError::InvalidValue {
                reason: "transaction root does not match signed header",
            });
        }
        Ok(())
    }
}

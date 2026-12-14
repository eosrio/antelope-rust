//! Streaming Spring v8 portable snapshot writer (`SnapshotWriter` & `SeekableSnapshotWriter`)
//! and byte-identical typed decode -> re-encode round-trip verifier (`roundtrip_snapshot`).
//!
//! Mirrors Spring `libraries/chain/snapshot.cpp` and `controller.cpp:2185-2342`:
//! - Writes `[MAGIC: u32 LE][FILE_FORMAT_VERSION: u32 LE]`, mandatory
//!   `eosio::chain::chain_snapshot_header` (`version = 8`), framed sections
//!   `[size: u64 LE][row_count: u64 LE][name\0][payload]`, and the `u64::MAX` EOF sentinel.
//! - Supports all **25** standard Spring v8 sections through typed Rust structs (including
//!   v8 chunked contract tables and inlined `permission_usage_object::last_used`) plus
//!   pass-through preservation of fork-specific unknown sections and trailing extension bytes.
//! - Operates in strictly bounded `O(1)` memory per section (zero whole-section buffering),
//!   scaling cleanly to multi-gigabyte snapshots such as 1.18 GiB `telos-testnet` and mainnets.

use std::io::{self, BufWriter, Seek, SeekFrom, Write};

use antelope_primitives::Checksum256;
use flate2::Compression;
use flate2::write::GzEncoder;
use hyperion_snapshot::types::{
    AccountMetadataRow, AccountRamCorrectionRow, AccountRow, BlockStateDataV8, BlockSummaryRow,
    ChainSnapshotHeader, CodeRow, DynamicGlobalPropertyRow, GeneratedTransactionRow,
    GlobalPropertyRow, Index64Row, Index128Row, Index256Row, IndexDoubleRow, IndexLongDoubleRow,
    KeyValueRow, PermissionLinkRow, PermissionRow, ProtocolStateRow, ResourceLimitsConfigRow,
    ResourceLimitsRow, ResourceLimitsStateRow, ResourceUsageRow, SectionData, TableIdRow,
    TransactionRow,
};
use hyperion_snapshot::{BinReader, BinWriter, FILE_FORMAT_VERSION, MAGIC};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::stream::{SnapshotFrameReader, SnapshotSource};
use crate::{SnapshotError, SnapshotSection, SnapshotVersion};

const OUT_BUF_LEN: usize = 256 * 1024;

/// Transparent `Write` wrapper that counts exact uncompressed bytes and computes
/// a streaming `SHA-256` digest over everything written to `inner`.
struct HashingWriter<W: Write> {
    inner: BufWriter<W>,
    hasher: Sha256,
    bytes_written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner: BufWriter::with_capacity(OUT_BUF_LEN, inner),
            hasher: Sha256::new(),
            bytes_written: 0,
        }
    }

    fn write_all_checked(&mut self, buf: &[u8], ctx: &'static str) -> Result<(), SnapshotError> {
        self.inner
            .write_all(buf)
            .map_err(|e| SnapshotError::Io(format!("write {ctx}: {e}")))?;
        self.hasher.update(buf);
        self.bytes_written += buf.len() as u64;
        Ok(())
    }

    fn flush_and_finish(mut self) -> Result<(W, u64, [u8; 32]), SnapshotError> {
        self.inner
            .flush()
            .map_err(|e| SnapshotError::Io(format!("flush snapshot output: {e}")))?;
        let inner = self
            .inner
            .into_inner()
            .map_err(|e| SnapshotError::Io(format!("finalize buffered writer: {e}")))?;
        Ok((inner, self.bytes_written, self.hasher.finalize().into()))
    }
}

/// Summary returned when a [`SnapshotWriter`] or [`SeekableSnapshotWriter`] finishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotWriteSummary {
    /// Snapshot version written (`V8`).
    pub version: SnapshotVersion,
    /// Total uncompressed bytes written (header + all sections + EOF marker).
    pub uncompressed_bytes: u64,
    /// `SHA-256` digest of the complete uncompressed snapshot stream.
    pub uncompressed_sha256: Checksum256,
    /// Total sections written (including `chain_snapshot_header`).
    pub sections_written: usize,
}

/// Streaming Spring v8 portable snapshot writer over any [`Write`] sink
/// (raw `.bin` file, `io::sink()` hasher, `Vec<u8>`, or gzip [`GzEncoder`]).
pub struct SnapshotWriter<W: Write> {
    sink: HashingWriter<W>,
    sections_written: usize,
    row_scratch: Vec<u8>,
}

impl<W: Write> SnapshotWriter<W> {
    /// Creates a new Spring v8 snapshot writer, immediately writing the file magic,
    /// format version (`1`), and mandatory `eosio::chain::chain_snapshot_header` (`version = 8`).
    pub fn new(writer: W) -> Result<Self, SnapshotError> {
        let mut this = Self {
            sink: HashingWriter::new(writer),
            sections_written: 0,
            row_scratch: Vec::with_capacity(4096),
        };
        this.sink
            .write_all_checked(&MAGIC.to_le_bytes(), "snapshot magic")?;
        this.sink
            .write_all_checked(&FILE_FORMAT_VERSION.to_le_bytes(), "file format version")?;

        let mut hdr_w = BinWriter::new();
        ChainSnapshotHeader {
            version: SnapshotVersion::V8.as_u32(),
        }
        .encode(&mut hdr_w);
        this.write_raw_frame(
            SnapshotSection::ChainSnapshotHeader.section_name(),
            1,
            hdr_w.as_slice(),
        )?;
        Ok(this)
    }

    /// Writes a pre-encoded complete section frame (`size | rows | name\0 | payload`).
    fn write_raw_frame(
        &mut self,
        name: &str,
        rows: u64,
        payload: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let size = 8u64 + name.len() as u64 + 1 + payload.len() as u64;
        self.sink
            .write_all_checked(&size.to_le_bytes(), "section size")?;
        self.sink
            .write_all_checked(&rows.to_le_bytes(), "section rows")?;
        self.sink
            .write_all_checked(name.as_bytes(), "section name")?;
        self.sink.write_all_checked(&[0u8], "section name nul")?;
        self.sink.write_all_checked(payload, "section payload")?;
        self.sections_written += 1;
        Ok(Sha256::digest(payload).into())
    }

    /// Writes a typed Spring v8 singleton section (`BlockState`, `GlobalProperty`,
    /// `ProtocolState`, `DynamicGlobalProperty`, `ResourceLimitsState`, or
    /// `ResourceLimitsConfig`) plus optional fork trailing extension bytes, returning
    /// the `SHA-256` digest of the encoded payload bytes.
    pub fn write_singleton_bytes(
        &mut self,
        section: SnapshotSection,
        encoded_row: &[u8],
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let payload_len = (encoded_row.len() + trailing_bytes.len()) as u64;
        let name = section.section_name();
        let size = 8u64 + name.len() as u64 + 1 + payload_len;
        self.sink
            .write_all_checked(&size.to_le_bytes(), "singleton size")?;
        self.sink
            .write_all_checked(&1u64.to_le_bytes(), "singleton rows")?;
        self.sink
            .write_all_checked(name.as_bytes(), "singleton name")?;
        self.sink.write_all_checked(&[0u8], "singleton name nul")?;
        self.sink
            .write_all_checked(encoded_row, "singleton payload")?;
        if !trailing_bytes.is_empty() {
            self.sink
                .write_all_checked(trailing_bytes, "singleton trailing bytes")?;
        }
        self.sections_written += 1;

        let mut h = Sha256::new();
        h.update(encoded_row);
        h.update(trailing_bytes);
        Ok(h.finalize().into())
    }

    /// Writes a typed `eosio::chain::block_state` section.
    pub fn write_block_state(
        &mut self,
        row: &BlockStateDataV8,
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_singleton_bytes(SnapshotSection::BlockState, w.as_slice(), trailing_bytes)
    }

    /// Writes a typed `eosio::chain::global_property_object` section.
    pub fn write_global_property(
        &mut self,
        row: &GlobalPropertyRow,
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_singleton_bytes(
            SnapshotSection::GlobalProperty,
            w.as_slice(),
            trailing_bytes,
        )
    }

    /// Writes an Ultra v8 `eosio::chain::global_property_object` section with inline
    /// `ultra_veto_enabled` at offset 48 inside `configuration`.
    pub fn write_ultra_global_property(
        &mut self,
        row: &GlobalPropertyRow,
        ultra_veto_enabled: u8,
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let mut w = BinWriter::new();
        antelope_state::encode_ultra_global_property_row(row, ultra_veto_enabled, &mut w).map_err(
            |e| SnapshotError::MalformedSection {
                section: SnapshotSection::GlobalProperty.section_name().to_owned(),
                detail: e.to_string(),
            },
        )?;
        self.write_singleton_bytes(
            SnapshotSection::GlobalProperty,
            w.as_slice(),
            trailing_bytes,
        )
    }

    /// Writes a typed `eosio::chain::protocol_state_object` section.
    pub fn write_protocol_state(
        &mut self,
        row: &ProtocolStateRow,
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_singleton_bytes(SnapshotSection::ProtocolState, w.as_slice(), trailing_bytes)
    }

    /// Writes a typed `eosio::chain::dynamic_global_property_object` section.
    pub fn write_dynamic_global_property(
        &mut self,
        row: &DynamicGlobalPropertyRow,
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_singleton_bytes(
            SnapshotSection::DynamicGlobalProperty,
            w.as_slice(),
            trailing_bytes,
        )
    }

    /// Writes a typed `eosio::chain::resource_limits::resource_limits_state_object` section.
    pub fn write_resource_limits_state(
        &mut self,
        row: &ResourceLimitsStateRow,
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_singleton_bytes(
            SnapshotSection::ResourceLimitsState,
            w.as_slice(),
            trailing_bytes,
        )
    }

    /// Writes a typed `eosio::chain::resource_limits::resource_limits_config_object` section.
    pub fn write_resource_limits_config(
        &mut self,
        row: &ResourceLimitsConfigRow,
        trailing_bytes: &[u8],
    ) -> Result<[u8; 32], SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_singleton_bytes(
            SnapshotSection::ResourceLimitsConfig,
            w.as_slice(),
            trailing_bytes,
        )
    }

    /// Begins a zero-buffer streaming section with a pre-known `(expected_rows, expected_payload_len)`.
    ///
    /// Writes the section frame header immediately and streams every typed row straight to
    /// the output sink; [`StreamingSectionWriter::finish`] strictly verifies that the exact
    /// byte count and row count match the declared frame header.
    pub fn begin_streaming_section<'a>(
        &'a mut self,
        name: &str,
        expected_rows: u64,
        expected_payload_len: u64,
    ) -> Result<StreamingSectionWriter<'a, W>, SnapshotError> {
        let size = 8u64 + name.len() as u64 + 1 + expected_payload_len;
        self.sink
            .write_all_checked(&size.to_le_bytes(), "streaming section size")?;
        self.sink
            .write_all_checked(&expected_rows.to_le_bytes(), "streaming section rows")?;
        self.sink
            .write_all_checked(name.as_bytes(), "streaming section name")?;
        self.sink
            .write_all_checked(&[0u8], "streaming section name nul")?;
        self.sections_written += 1;

        Ok(StreamingSectionWriter {
            sink: &mut self.sink,
            scratch: &mut self.row_scratch,
            section_name: name.to_owned(),
            expected_rows,
            expected_payload_len,
            rows_written: 0,
            bytes_written: 0,
            section_hasher: Sha256::new(),
        })
    }

    /// Writes any typed [`SectionData`] (buffered convenience API for in-memory construction
    /// and non-seekable sinks).
    pub fn write_section_buffered(
        &mut self,
        section: &SectionData,
    ) -> Result<[u8; 32], SnapshotError> {
        match section {
            SectionData::ChainSnapshotHeader(_) => Err(SnapshotError::MalformedSection {
                section: SnapshotSection::ChainSnapshotHeader
                    .section_name()
                    .to_owned(),
                detail:
                    "chain_snapshot_header is already written automatically by SnapshotWriter::new"
                        .to_owned(),
            }),
            SectionData::BlockState(v) => self.write_block_state(v, &[]),
            SectionData::GlobalProperty(v) => self.write_global_property(v, &[]),
            SectionData::ProtocolState(v) => self.write_protocol_state(v, &[]),
            SectionData::DynamicGlobalProperty(v) => self.write_dynamic_global_property(v, &[]),
            SectionData::ResourceLimitsState(v) => self.write_resource_limits_state(v, &[]),
            SectionData::ResourceLimitsConfig(v) => self.write_resource_limits_config(v, &[]),
            SectionData::Account(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::Account.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::AccountMetadata(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::AccountMetadata.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::AccountRamCorrection(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::AccountRamCorrection.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::BlockSummary(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::BlockSummary.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::Transaction(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::Transaction.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::GeneratedTransaction(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::GeneratedTransaction.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::TableId(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::TableId.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::Code(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::Code.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::KeyValue(rows) => {
                let (sec_rows, payload) = encode_chunked(
                    rows,
                    |r| r.table_id,
                    |w, r| {
                        w.write_u64(r.primary_key);
                        w.write_u64(r.payer);
                        w.write_bytes(&r.value);
                    },
                );
                self.write_raw_frame(SnapshotSection::KeyValue.section_name(), sec_rows, &payload)
            }
            SectionData::Index64(rows) => {
                let (sec_rows, payload) = encode_chunked(
                    rows,
                    |r| r.table_id,
                    |w, r| {
                        w.write_u64(r.primary_key);
                        w.write_u64(r.payer);
                        w.write_u64(r.secondary_key);
                    },
                );
                self.write_raw_frame(SnapshotSection::Index64.section_name(), sec_rows, &payload)
            }
            SectionData::Index128(rows) => {
                let (sec_rows, payload) = encode_chunked(
                    rows,
                    |r| r.table_id,
                    |w, r| {
                        w.write_u64(r.primary_key);
                        w.write_u64(r.payer);
                        w.write_u128(r.secondary_key);
                    },
                );
                self.write_raw_frame(SnapshotSection::Index128.section_name(), sec_rows, &payload)
            }
            SectionData::Index256(rows) => {
                let (sec_rows, payload) = encode_chunked(
                    rows,
                    |r| r.table_id,
                    |w, r| {
                        w.write_u64(r.primary_key);
                        w.write_u64(r.payer);
                        w.write_u128(r.secondary_key[0]);
                        w.write_u128(r.secondary_key[1]);
                    },
                );
                self.write_raw_frame(SnapshotSection::Index256.section_name(), sec_rows, &payload)
            }
            SectionData::IndexDouble(rows) => {
                let (sec_rows, payload) = encode_chunked(
                    rows,
                    |r| r.table_id,
                    |w, r| {
                        w.write_u64(r.primary_key);
                        w.write_u64(r.payer);
                        w.write_u64(r.secondary_key_bits);
                    },
                );
                self.write_raw_frame(
                    SnapshotSection::IndexDouble.section_name(),
                    sec_rows,
                    &payload,
                )
            }
            SectionData::IndexLongDouble(rows) => {
                let (sec_rows, payload) = encode_chunked(
                    rows,
                    |r| r.table_id,
                    |w, r| {
                        w.write_u64(r.primary_key);
                        w.write_u64(r.payer);
                        w.write_raw(&r.secondary_key_bits);
                    },
                );
                self.write_raw_frame(
                    SnapshotSection::IndexLongDouble.section_name(),
                    sec_rows,
                    &payload,
                )
            }
            SectionData::Permission(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::Permission.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::PermissionLink(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::PermissionLink.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::ResourceLimits(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::ResourceLimits.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::ResourceUsage(rows) => {
                let mut w = BinWriter::new();
                for r in rows {
                    r.encode(&mut w);
                }
                self.write_raw_frame(
                    SnapshotSection::ResourceUsage.section_name(),
                    rows.len() as u64,
                    w.as_slice(),
                )
            }
            SectionData::Unknown { name, rows, raw } => self.write_raw_frame(name, *rows, raw),
        }
    }

    /// Writes the `u64::MAX` EOF sentinel, flushes the underlying writer, and returns
    /// `(inner_writer, SnapshotWriteSummary)`.
    pub fn finish(mut self) -> Result<(W, SnapshotWriteSummary), SnapshotError> {
        self.sink
            .write_all_checked(&u64::MAX.to_le_bytes(), "eof sentinel")?;
        let sections_written = self.sections_written;
        let (inner, uncompressed_bytes, digest) = self.sink.flush_and_finish()?;
        Ok((
            inner,
            SnapshotWriteSummary {
                version: SnapshotVersion::V8,
                uncompressed_bytes,
                uncompressed_sha256: Checksum256::from_bytes(digest),
                sections_written,
            },
        ))
    }
}

impl<W: Write> SnapshotWriter<GzEncoder<W>> {
    /// Creates a gzip-compressed `.bin.gz` streaming Spring v8 snapshot writer.
    pub fn with_gzip(writer: W, compression: Compression) -> Result<Self, SnapshotError> {
        Self::new(GzEncoder::new(writer, compression))
    }
}

/// Zero-section-buffer typed row encoder for one open streaming section inside [`SnapshotWriter`].
pub struct StreamingSectionWriter<'a, W: Write> {
    sink: &'a mut HashingWriter<W>,
    scratch: &'a mut Vec<u8>,
    section_name: String,
    expected_rows: u64,
    expected_payload_len: u64,
    rows_written: u64,
    bytes_written: u64,
    section_hasher: Sha256,
}

impl<W: Write> StreamingSectionWriter<'_, W> {
    fn emit_raw_bytes(&mut self, bytes: &[u8], ctx: &'static str) -> Result<(), SnapshotError> {
        self.sink.write_all_checked(bytes, ctx)?;
        self.section_hasher.update(bytes);
        self.bytes_written += bytes.len() as u64;
        Ok(())
    }

    fn emit_encoded_row(
        &mut self,
        encode_fn: impl FnOnce(&mut BinWriter),
    ) -> Result<(), SnapshotError> {
        let mut w = BinWriter::new();
        encode_fn(&mut w);
        self.emit_raw_bytes(w.as_slice(), "typed row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`AccountRow`].
    pub fn write_account_row(&mut self, row: &AccountRow) -> Result<(), SnapshotError> {
        self.scratch.clear();
        self.scratch.extend_from_slice(&row.name.to_le_bytes());
        self.scratch
            .extend_from_slice(&row.creation_date.to_le_bytes());
        write_varuint32_vec(self.scratch, row.abi.len() as u32);
        self.scratch.extend_from_slice(&row.abi);
        let bytes = std::mem::take(self.scratch);
        let res = self.emit_raw_bytes(&bytes, "account row");
        *self.scratch = bytes;
        res?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`AccountMetadataRow`].
    pub fn write_account_metadata_row(
        &mut self,
        row: &AccountMetadataRow,
    ) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 86];
        buf[0..8].copy_from_slice(&row.name.to_le_bytes());
        buf[8..16].copy_from_slice(&row.recv_sequence.to_le_bytes());
        buf[16..24].copy_from_slice(&row.auth_sequence.to_le_bytes());
        buf[24..32].copy_from_slice(&row.code_sequence.to_le_bytes());
        buf[32..40].copy_from_slice(&row.abi_sequence.to_le_bytes());
        buf[40..72].copy_from_slice(&row.code_hash);
        buf[72..80].copy_from_slice(&row.last_code_update.to_le_bytes());
        buf[80..84].copy_from_slice(&row.flags.to_le_bytes());
        buf[84] = row.vm_type;
        buf[85] = row.vm_version;
        self.emit_raw_bytes(&buf, "account_metadata row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`AccountRamCorrectionRow`].
    pub fn write_account_ram_correction_row(
        &mut self,
        row: &AccountRamCorrectionRow,
    ) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&row.name.to_le_bytes());
        buf[8..16].copy_from_slice(&row.ram_correction.to_le_bytes());
        self.emit_raw_bytes(&buf, "account_ram_correction row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`BlockSummaryRow`].
    pub fn write_block_summary_row(&mut self, row: &BlockSummaryRow) -> Result<(), SnapshotError> {
        self.emit_raw_bytes(&row.block_id, "block_summary row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`TransactionRow`].
    pub fn write_transaction_row(&mut self, row: &TransactionRow) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 36];
        buf[0..4].copy_from_slice(&row.expiration.to_le_bytes());
        buf[4..36].copy_from_slice(&row.trx_id);
        self.emit_raw_bytes(&buf, "transaction row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`GeneratedTransactionRow`].
    pub fn write_generated_transaction_row(
        &mut self,
        row: &GeneratedTransactionRow,
    ) -> Result<(), SnapshotError> {
        self.emit_encoded_row(|w| row.encode(w))
    }

    /// Encodes one typed [`TableIdRow`].
    pub fn write_table_id_row(&mut self, row: &TableIdRow) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 36];
        buf[0..8].copy_from_slice(&row.code.to_le_bytes());
        buf[8..16].copy_from_slice(&row.scope.to_le_bytes());
        buf[16..24].copy_from_slice(&row.table.to_le_bytes());
        buf[24..32].copy_from_slice(&row.payer.to_le_bytes());
        buf[32..36].copy_from_slice(&row.count.to_le_bytes());
        self.emit_raw_bytes(&buf, "table_id row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`CodeRow`].
    pub fn write_code_row(&mut self, row: &CodeRow) -> Result<(), SnapshotError> {
        self.scratch.clear();
        self.scratch.extend_from_slice(&row.code_hash);
        write_varuint32_vec(self.scratch, row.code.len() as u32);
        self.scratch.extend_from_slice(&row.code);
        self.scratch
            .extend_from_slice(&row.code_ref_count.to_le_bytes());
        self.scratch
            .extend_from_slice(&row.first_block_used.to_le_bytes());
        self.scratch.push(row.vm_type);
        self.scratch.push(row.vm_version);
        let bytes = std::mem::take(self.scratch);
        let res = self.emit_raw_bytes(&bytes, "code row");
        *self.scratch = bytes;
        res?;
        self.rows_written += 1;
        Ok(())
    }

    /// Writes the Spring v8 chunk header (`table_id: i64`, `count: varuint32`) for a
    /// contract database section, incrementing `rows_written` by `2` to match
    /// `controller.cpp:2208-2209`.
    pub fn begin_contract_chunk(&mut self, table_id: i64, count: u32) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 13];
        buf[0..8].copy_from_slice(&table_id.to_le_bytes());
        let vu_len = write_varuint32_slice(&mut buf[8..], count);
        self.emit_raw_bytes(&buf[..8 + vu_len], "contract chunk header")?;
        self.rows_written += 2;
        Ok(())
    }

    /// Encodes one typed [`KeyValueRow`] inside an active contract chunk.
    pub fn write_key_value_row(&mut self, row: &KeyValueRow) -> Result<(), SnapshotError> {
        self.scratch.clear();
        self.scratch
            .extend_from_slice(&row.primary_key.to_le_bytes());
        self.scratch.extend_from_slice(&row.payer.to_le_bytes());
        write_varuint32_vec(self.scratch, row.value.len() as u32);
        self.scratch.extend_from_slice(&row.value);
        let bytes = std::mem::take(self.scratch);
        let res = self.emit_raw_bytes(&bytes, "key_value row");
        *self.scratch = bytes;
        res?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`Index64Row`] inside an active contract chunk.
    pub fn write_index64_row(&mut self, row: &Index64Row) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 24];
        buf[0..8].copy_from_slice(&row.primary_key.to_le_bytes());
        buf[8..16].copy_from_slice(&row.payer.to_le_bytes());
        buf[16..24].copy_from_slice(&row.secondary_key.to_le_bytes());
        self.emit_raw_bytes(&buf, "index64 row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`Index128Row`] inside an active contract chunk.
    pub fn write_index128_row(&mut self, row: &Index128Row) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&row.primary_key.to_le_bytes());
        buf[8..16].copy_from_slice(&row.payer.to_le_bytes());
        buf[16..32].copy_from_slice(&row.secondary_key.to_le_bytes());
        self.emit_raw_bytes(&buf, "index128 row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`Index256Row`] inside an active contract chunk.
    pub fn write_index256_row(&mut self, row: &Index256Row) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 48];
        buf[0..8].copy_from_slice(&row.primary_key.to_le_bytes());
        buf[8..16].copy_from_slice(&row.payer.to_le_bytes());
        buf[16..32].copy_from_slice(&row.secondary_key[0].to_le_bytes());
        buf[32..48].copy_from_slice(&row.secondary_key[1].to_le_bytes());
        self.emit_raw_bytes(&buf, "index256 row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`IndexDoubleRow`] inside an active contract chunk (exact raw IEEE-754 bits).
    pub fn write_index_double_row(&mut self, row: &IndexDoubleRow) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 24];
        buf[0..8].copy_from_slice(&row.primary_key.to_le_bytes());
        buf[8..16].copy_from_slice(&row.payer.to_le_bytes());
        buf[16..24].copy_from_slice(&row.secondary_key_bits.to_le_bytes());
        self.emit_raw_bytes(&buf, "index_double row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`IndexLongDoubleRow`] inside an active contract chunk (exact raw 128-bit IEEE-754 bits).
    pub fn write_index_long_double_row(
        &mut self,
        row: &IndexLongDoubleRow,
    ) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&row.primary_key.to_le_bytes());
        buf[8..16].copy_from_slice(&row.payer.to_le_bytes());
        buf[16..32].copy_from_slice(&row.secondary_key_bits);
        self.emit_raw_bytes(&buf, "index_long_double row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`PermissionRow`] (including inlined `last_used` and typed `Authority`).
    pub fn write_permission_row(&mut self, row: &PermissionRow) -> Result<(), SnapshotError> {
        self.emit_encoded_row(|w| row.encode(w))
    }

    /// Writes one pre-validated `fc::raw` `permission_object` row (supporting core `K1`/`R1`/`WA`
    /// as well as Alcor fork `EM`/`ED` public keys).
    pub fn write_permission_row_raw(&mut self, raw: &[u8]) -> Result<(), SnapshotError> {
        self.emit_raw_bytes(raw, "permission row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`PermissionLinkRow`].
    pub fn write_permission_link_row(
        &mut self,
        row: &PermissionLinkRow,
    ) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&row.account.to_le_bytes());
        buf[8..16].copy_from_slice(&row.code.to_le_bytes());
        buf[16..24].copy_from_slice(&row.message_type.to_le_bytes());
        buf[24..32].copy_from_slice(&row.required_permission.to_le_bytes());
        self.emit_raw_bytes(&buf, "permission_link row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`ResourceLimitsRow`].
    pub fn write_resource_limits_row(
        &mut self,
        row: &ResourceLimitsRow,
    ) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 32];
        buf[0..8].copy_from_slice(&row.owner.to_le_bytes());
        buf[8..16].copy_from_slice(&row.net_weight.to_le_bytes());
        buf[16..24].copy_from_slice(&row.cpu_weight.to_le_bytes());
        buf[24..32].copy_from_slice(&row.ram_bytes.to_le_bytes());
        self.emit_raw_bytes(&buf, "resource_limits row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Encodes one typed [`ResourceUsageRow`].
    pub fn write_resource_usage_row(
        &mut self,
        row: &ResourceUsageRow,
    ) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 56];
        buf[0..8].copy_from_slice(&row.owner.to_le_bytes());
        buf[8..12].copy_from_slice(&row.net_usage.last_ordinal.to_le_bytes());
        buf[12..20].copy_from_slice(&row.net_usage.value_ex.to_le_bytes());
        buf[20..28].copy_from_slice(&row.net_usage.consumed.to_le_bytes());
        buf[28..32].copy_from_slice(&row.cpu_usage.last_ordinal.to_le_bytes());
        buf[32..40].copy_from_slice(&row.cpu_usage.value_ex.to_le_bytes());
        buf[40..48].copy_from_slice(&row.cpu_usage.consumed.to_le_bytes());
        buf[48..56].copy_from_slice(&row.ram_usage.to_le_bytes());
        self.emit_raw_bytes(&buf, "resource_usage row")?;
        self.rows_written += 1;
        Ok(())
    }

    /// Appends raw trailing fork-extension bytes (without incrementing `rows_written`).
    pub fn write_trailing_bytes(&mut self, bytes: &[u8]) -> Result<(), SnapshotError> {
        self.emit_raw_bytes(bytes, "trailing extension bytes")
    }

    /// Streams raw payload bytes for an unrecognized fork-specific section.
    pub fn write_unknown_chunk(&mut self, bytes: &[u8]) -> Result<(), SnapshotError> {
        self.emit_raw_bytes(bytes, "unknown fork section bytes")
    }

    /// Marks the declared row count for an unknown fork-specific section pass-through.
    pub fn set_unknown_rows_written(&mut self, rows: u64) {
        self.rows_written = rows;
    }

    /// Verifies exact `bytes_written == expected_payload_len` and `rows_written == expected_rows`
    /// and returns the per-section output `SHA-256` digest.
    pub fn finish(self) -> Result<[u8; 32], SnapshotError> {
        if self.bytes_written != self.expected_payload_len {
            return Err(SnapshotError::MalformedSection {
                section: self.section_name,
                detail: format!(
                    "streaming section byte count mismatch: wrote {} bytes, expected {}",
                    self.bytes_written, self.expected_payload_len
                ),
            });
        }
        if self.rows_written != self.expected_rows {
            return Err(SnapshotError::MalformedSection {
                section: self.section_name,
                detail: format!(
                    "streaming section row count mismatch: wrote {} rows, expected {}",
                    self.rows_written, self.expected_rows
                ),
            });
        }
        Ok(self.section_hasher.finalize().into())
    }
}

/// Seekable `O(1)`-RAM Spring v8 snapshot writer for creating fresh snapshots directly
/// to disk (`File`) or `Cursor<Vec<u8>>` without knowing section row counts or byte
/// lengths ahead of time (patches `[size, rows]` via `Seek` on section completion,
/// matching Spring's `ostream_snapshot_writer`).
pub struct SeekableSnapshotWriter<W: Write + Seek> {
    inner: BufWriter<W>,
    sections_written: usize,
}

impl<W: Write + Seek> SeekableSnapshotWriter<W> {
    /// Creates a new seekable Spring v8 writer, immediately writing the magic,
    /// format version `1`, and `chain_snapshot_header (version = 8)`.
    pub fn new(writer: W) -> Result<Self, SnapshotError> {
        let mut this = Self {
            inner: BufWriter::with_capacity(OUT_BUF_LEN, writer),
            sections_written: 0,
        };
        this.write_raw(&MAGIC.to_le_bytes(), "magic")?;
        this.write_raw(&FILE_FORMAT_VERSION.to_le_bytes(), "file format version")?;
        let mut hdr_w = BinWriter::new();
        ChainSnapshotHeader {
            version: SnapshotVersion::V8.as_u32(),
        }
        .encode(&mut hdr_w);
        let mut sec = this.begin_section(SnapshotSection::ChainSnapshotHeader.section_name())?;
        sec.write_row_bytes(hdr_w.as_slice(), 1)?;
        sec.finish()?;
        Ok(this)
    }

    fn write_raw(&mut self, bytes: &[u8], ctx: &'static str) -> Result<(), SnapshotError> {
        self.inner
            .write_all(bytes)
            .map_err(|e| SnapshotError::Io(format!("seekable write {ctx}: {e}")))
    }

    /// Begins a new section with placeholder `[size = 0, rows = 0]` patched on [`SeekableSectionWriter::finish`].
    pub fn begin_section<'a>(
        &'a mut self,
        name: &str,
    ) -> Result<SeekableSectionWriter<'a, W>, SnapshotError> {
        let frame_start = self
            .inner
            .stream_position()
            .map_err(|e| SnapshotError::Io(format!("stream_position: {e}")))?;
        self.write_raw(&0u64.to_le_bytes(), "placeholder size")?;
        self.write_raw(&0u64.to_le_bytes(), "placeholder rows")?;
        self.write_raw(name.as_bytes(), "section name")?;
        self.write_raw(&[0u8], "section name nul")?;
        self.sections_written += 1;

        Ok(SeekableSectionWriter {
            inner: &mut self.inner,
            frame_start,
            name_len: name.len() as u64,
            rows_written: 0,
            payload_bytes: 0,
        })
    }

    /// Writes the `u64::MAX` EOF sentinel, flushes, and returns `(inner, sections_written)`.
    pub fn finish(mut self) -> Result<(W, usize), SnapshotError> {
        self.write_raw(&u64::MAX.to_le_bytes(), "eof sentinel")?;
        self.inner
            .flush()
            .map_err(|e| SnapshotError::Io(format!("flush seekable writer: {e}")))?;
        let inner = self
            .inner
            .into_inner()
            .map_err(|e| SnapshotError::Io(format!("into_inner seekable writer: {e}")))?;
        Ok((inner, self.sections_written))
    }
}

/// Open section handle for [`SeekableSnapshotWriter`]; patches exact `[size, rows]` via `Seek` on [`Self::finish`].
pub struct SeekableSectionWriter<'a, W: Write + Seek> {
    inner: &'a mut BufWriter<W>,
    frame_start: u64,
    name_len: u64,
    rows_written: u64,
    payload_bytes: u64,
}

impl<W: Write + Seek> SeekableSectionWriter<'_, W> {
    /// Writes raw encoded row bytes and increments the section row count by `row_delta`.
    pub fn write_row_bytes(&mut self, bytes: &[u8], row_delta: u64) -> Result<(), SnapshotError> {
        self.inner
            .write_all(bytes)
            .map_err(|e| SnapshotError::Io(format!("seekable row write: {e}")))?;
        self.payload_bytes += bytes.len() as u64;
        self.rows_written += row_delta;
        Ok(())
    }

    /// Writes one typed [`AccountRow`].
    pub fn write_account_row(&mut self, row: &AccountRow) -> Result<(), SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_row_bytes(w.as_slice(), 1)
    }

    /// Writes one typed [`TableIdRow`].
    pub fn write_table_id_row(&mut self, row: &TableIdRow) -> Result<(), SnapshotError> {
        let mut w = BinWriter::new();
        row.encode(&mut w);
        self.write_row_bytes(w.as_slice(), 1)
    }

    /// Writes a Spring v8 contract chunk header (`table_id`, `count`, row delta = `2`).
    pub fn begin_contract_chunk(&mut self, table_id: i64, count: u32) -> Result<(), SnapshotError> {
        let mut buf = [0u8; 13];
        buf[0..8].copy_from_slice(&table_id.to_le_bytes());
        let vu_len = write_varuint32_slice(&mut buf[8..], count);
        self.write_row_bytes(&buf[..8 + vu_len], 2)
    }

    /// Writes one typed [`KeyValueRow`] inside an active contract chunk.
    pub fn write_key_value_row(&mut self, row: &KeyValueRow) -> Result<(), SnapshotError> {
        let mut w = BinWriter::new();
        w.write_u64(row.primary_key);
        w.write_u64(row.payer);
        w.write_bytes(&row.value);
        self.write_row_bytes(w.as_slice(), 1)
    }

    /// Seeks back to the section frame header, patches exact `[size, rows]`, and returns to end.
    pub fn finish(self) -> Result<(u64, u64), SnapshotError> {
        let end_pos = self
            .inner
            .stream_position()
            .map_err(|e| SnapshotError::Io(format!("stream_position end: {e}")))?;
        let size = 8u64 + self.name_len + 1 + self.payload_bytes;
        self.inner
            .seek(SeekFrom::Start(self.frame_start))
            .map_err(|e| SnapshotError::Io(format!("seek header patch: {e}")))?;
        self.inner
            .write_all(&size.to_le_bytes())
            .map_err(|e| SnapshotError::Io(format!("patch section size: {e}")))?;
        self.inner
            .write_all(&self.rows_written.to_le_bytes())
            .map_err(|e| SnapshotError::Io(format!("patch section rows: {e}")))?;
        self.inner
            .seek(SeekFrom::Start(end_pos))
            .map_err(|e| SnapshotError::Io(format!("seek back to end: {e}")))?;
        Ok((self.rows_written, self.payload_bytes))
    }
}

/// Configuration options for [`roundtrip_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTripOptions {
    /// Tolerate and pass through fork-specific unknown sections (default: `true`).
    pub allow_unknown_sections: bool,
    /// Tolerate and preserve fork-specific trailing extension bytes on standard sections (default: `true`).
    pub allow_trailing_bytes: bool,
    /// Require all 25 standard Spring v8 sections to be present (default: `false`).
    pub require_all_25_sections: bool,
}

impl Default for RoundTripOptions {
    fn default() -> Self {
        Self {
            allow_unknown_sections: true,
            allow_trailing_bytes: true,
            require_all_25_sections: false,
        }
    }
}

/// Per-section byte-identical verification record emitted by [`roundtrip_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionRoundTripResult {
    /// Raw section name string.
    pub name: String,
    /// Recognized standard Spring v8 section, or `None` for fork-specific unknown sections.
    pub kind: Option<SnapshotSection>,
    /// True if decoded through typed Rust structs and re-encoded (false only for unknown fork sections).
    pub typed_roundtrip: bool,
    /// Logical data row count (excludes chunk headers on contract tables).
    pub logical_rows: u64,
    /// Declared section header row count.
    pub declared_rows: u64,
    /// Section payload length in bytes.
    pub payload_bytes: u64,
    /// Fork-specific trailing extension bytes preserved on this section.
    pub trailing_bytes: u64,
    /// `SHA-256` of input section payload bytes.
    pub input_sha256: Checksum256,
    /// `SHA-256` of re-encoded output section payload bytes.
    pub output_sha256: Checksum256,
    /// True iff `input_sha256 == output_sha256`.
    pub byte_identical: bool,
}

/// Complete byte-identical round-trip proof report returned by [`roundtrip_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundTripReport {
    /// Validated snapshot schema version (`V8`).
    pub version: SnapshotVersion,
    /// Head block number decoded from `eosio::chain::block_state`.
    pub block_num: u32,
    /// Total uncompressed bytes read from the input snapshot stream.
    pub input_uncompressed_bytes: u64,
    /// Total uncompressed bytes written by [`SnapshotWriter`].
    pub output_uncompressed_bytes: u64,
    /// Full-stream `SHA-256` of the uncompressed input snapshot.
    pub input_uncompressed_sha256: Checksum256,
    /// Full-stream `SHA-256` of the re-encoded uncompressed output snapshot.
    pub output_uncompressed_sha256: Checksum256,
    /// Count of standard Spring v8 sections round-tripped through typed Rust codecs.
    pub standard_sections_roundtripped: usize,
    /// Count of unknown fork-specific sections passed through cleanly.
    pub unknown_sections_passthrough: usize,
    /// Total logical rows decoded and re-encoded across all standard sections.
    pub total_logical_rows: u64,
    /// True iff full-stream bytes, full-stream SHA-256, and every single section SHA-256 match identically.
    pub byte_identical: bool,
    /// Section-by-section verification breakdown.
    pub sections: Vec<SectionRoundTripResult>,
}

/// Decodes every single row of every standard section of `source` into typed Rust structs,
/// re-encodes the full snapshot through [`SnapshotWriter`] into a zero-disk streaming
/// `SHA-256` sink, and proves `input_uncompressed_sha256 == output_uncompressed_sha256`.
pub fn roundtrip_snapshot<'a>(
    source: impl Into<SnapshotSource<'a>>,
    options: RoundTripOptions,
) -> Result<RoundTripReport, SnapshotError> {
    let (_sink, report) = roundtrip_snapshot_to_writer(source, io::sink(), options)?;
    Ok(report)
}

/// Same as [`roundtrip_snapshot`], while simultaneously streaming the re-encoded snapshot
/// bytes into `writer` (e.g. a `.bin` `File`, `GzEncoder<File>`, or `Vec<u8>`).
pub fn roundtrip_snapshot_to_writer<'a, W: Write>(
    source: impl Into<SnapshotSource<'a>>,
    writer: W,
    options: RoundTripOptions,
) -> Result<(W, RoundTripReport), SnapshotError> {
    let mut reader = SnapshotFrameReader::open(source.into(), true)?;
    let version = reader.version();
    let mut snap_writer = SnapshotWriter::new(writer)?;

    let hdr_bytes = version.as_u32().to_le_bytes();
    let hdr_hash = Checksum256::from_bytes(Sha256::digest(hdr_bytes).into());
    let mut sections = vec![SectionRoundTripResult {
        name: SnapshotSection::ChainSnapshotHeader
            .section_name()
            .to_owned(),
        kind: Some(SnapshotSection::ChainSnapshotHeader),
        typed_roundtrip: true,
        logical_rows: 1,
        declared_rows: 1,
        payload_bytes: 4,
        trailing_bytes: 0,
        input_sha256: hdr_hash,
        output_sha256: hdr_hash,
        byte_identical: true,
    }];

    let mut standard_seen = std::collections::BTreeSet::new();
    standard_seen.insert(SnapshotSection::ChainSnapshotHeader);
    let mut unknown_sections_passthrough = 0usize;
    let mut total_logical_rows = 1u64;
    let mut block_num = 0u32;

    while let Some(frame) = reader.next_section()? {
        match frame.kind {
            None => {
                if !options.allow_unknown_sections {
                    return Err(SnapshotError::MalformedSection {
                        section: frame.name,
                        detail:
                            "unknown fork section encountered with allow_unknown_sections=false"
                                .to_owned(),
                    });
                }
                let mut stream = reader.section_stream_hashed(&frame);
                let mut sec_w = snap_writer.begin_streaming_section(
                    &frame.name,
                    frame.rows,
                    frame.payload_len,
                )?;
                stream.copy_remaining_to(|chunk| sec_w.write_unknown_chunk(chunk))?;
                sec_w.set_unknown_rows_written(frame.rows);
                let out_hash = sec_w.finish()?;
                let in_hash = stream.finish_section_hash().unwrap_or([0u8; 32]);
                unknown_sections_passthrough += 1;
                sections.push(SectionRoundTripResult {
                    name: frame.name,
                    kind: None,
                    typed_roundtrip: false,
                    logical_rows: frame.rows,
                    declared_rows: frame.rows,
                    payload_bytes: frame.payload_len,
                    trailing_bytes: 0,
                    input_sha256: Checksum256::from_bytes(in_hash),
                    output_sha256: Checksum256::from_bytes(out_hash),
                    byte_identical: in_hash == out_hash,
                });
            }
            Some(SnapshotSection::ChainSnapshotHeader) => {
                return Err(SnapshotError::MalformedSection {
                    section: frame.name,
                    detail: "duplicate chain_snapshot_header section".to_owned(),
                });
            }
            Some(section) => {
                if !standard_seen.insert(section) {
                    return Err(SnapshotError::MalformedSection {
                        section: frame.name,
                        detail: "duplicate snapshot section".to_owned(),
                    });
                }
                let mut stream = reader.section_stream_hashed(&frame);

                let (logical_rows, trailing_bytes, out_hash) = match section {
                    SnapshotSection::BlockState => {
                        let payload = stream.read_singleton_payload()?;
                        let mut br = BinReader::new(&payload);
                        let row = BlockStateDataV8::decode(&mut br).map_err(|e| {
                            SnapshotError::MalformedSection {
                                section: frame.name.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                        if let Some(bn) = row.block_num() {
                            block_num = bn;
                        }
                        let trailing =
                            checked_trailing(&frame.name, &payload, br.position(), options)?;
                        let h = snap_writer.write_block_state(&row, trailing)?;
                        (1, trailing.len() as u64, h)
                    }
                    SnapshotSection::GlobalProperty => {
                        let payload = stream.read_singleton_payload()?;
                        let mut br = BinReader::new(&payload);
                        let row = GlobalPropertyRow::decode(&mut br).map_err(|e| {
                            SnapshotError::MalformedSection {
                                section: frame.name.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                        let trailing =
                            checked_trailing(&frame.name, &payload, br.position(), options)?;
                        let h = snap_writer.write_global_property(&row, trailing)?;
                        (1, trailing.len() as u64, h)
                    }
                    SnapshotSection::ProtocolState => {
                        let payload = stream.read_singleton_payload()?;
                        let mut br = BinReader::new(&payload);
                        let row = ProtocolStateRow::decode(&mut br).map_err(|e| {
                            SnapshotError::MalformedSection {
                                section: frame.name.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                        let trailing =
                            checked_trailing(&frame.name, &payload, br.position(), options)?;
                        let h = snap_writer.write_protocol_state(&row, trailing)?;
                        (1, trailing.len() as u64, h)
                    }
                    SnapshotSection::DynamicGlobalProperty => {
                        let payload = stream.read_singleton_payload()?;
                        let mut br = BinReader::new(&payload);
                        let row = DynamicGlobalPropertyRow::decode(&mut br).map_err(|e| {
                            SnapshotError::MalformedSection {
                                section: frame.name.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                        let trailing =
                            checked_trailing(&frame.name, &payload, br.position(), options)?;
                        let h = snap_writer.write_dynamic_global_property(&row, trailing)?;
                        (1, trailing.len() as u64, h)
                    }
                    SnapshotSection::ResourceLimitsState => {
                        let payload = stream.read_singleton_payload()?;
                        let mut br = BinReader::new(&payload);
                        let row = ResourceLimitsStateRow::decode(&mut br).map_err(|e| {
                            SnapshotError::MalformedSection {
                                section: frame.name.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                        let trailing =
                            checked_trailing(&frame.name, &payload, br.position(), options)?;
                        let h = snap_writer.write_resource_limits_state(&row, trailing)?;
                        (1, trailing.len() as u64, h)
                    }
                    SnapshotSection::ResourceLimitsConfig => {
                        let payload = stream.read_singleton_payload()?;
                        let mut br = BinReader::new(&payload);
                        let row = ResourceLimitsConfigRow::decode(&mut br).map_err(|e| {
                            SnapshotError::MalformedSection {
                                section: frame.name.clone(),
                                detail: e.to_string(),
                            }
                        })?;
                        let trailing =
                            checked_trailing(&frame.name, &payload, br.position(), options)?;
                        let h = snap_writer.write_resource_limits_config(&row, trailing)?;
                        (1, trailing.len() as u64, h)
                    }
                    _ => {
                        let mut sec_w = snap_writer.begin_streaming_section(
                            &frame.name,
                            frame.rows,
                            frame.payload_len,
                        )?;
                        let logical_rows = roundtrip_multi_row_section(
                            section,
                            frame.rows,
                            &mut stream,
                            &mut sec_w,
                        )?;
                        let trailing = if stream.remaining() > 0 {
                            if !options.allow_trailing_bytes {
                                return Err(SnapshotError::MalformedSection {
                                    section: frame.name.clone(),
                                    detail: format!(
                                        "unexpected {} trailing bytes after decoding {} rows",
                                        stream.remaining(),
                                        frame.rows
                                    ),
                                });
                            }
                            stream.copy_remaining_to(|chunk| sec_w.write_trailing_bytes(chunk))?
                        } else {
                            0
                        };
                        let h = sec_w.finish()?;
                        (logical_rows, trailing, h)
                    }
                };

                let in_hash = stream.finish_section_hash().unwrap_or([0u8; 32]);
                total_logical_rows += logical_rows;
                sections.push(SectionRoundTripResult {
                    name: frame.name,
                    kind: Some(section),
                    typed_roundtrip: true,
                    logical_rows,
                    declared_rows: frame.rows,
                    payload_bytes: frame.payload_len,
                    trailing_bytes,
                    input_sha256: Checksum256::from_bytes(in_hash),
                    output_sha256: Checksum256::from_bytes(out_hash),
                    byte_identical: in_hash == out_hash,
                });
            }
        }
    }

    if options.require_all_25_sections {
        for &sec in &SnapshotSection::ALL {
            if !standard_seen.contains(&sec) {
                return Err(SnapshotError::MissingSection(sec.section_name()));
            }
        }
    }

    let (input_uncompressed_bytes, input_sha_opt) = reader.finish();
    let input_uncompressed_sha256 = Checksum256::from_bytes(input_sha_opt.unwrap_or([0u8; 32]));
    let (inner_writer, write_summary) = snap_writer.finish()?;

    let all_sections_identical = sections.iter().all(|s| s.byte_identical);
    let byte_identical = all_sections_identical
        && input_uncompressed_bytes == write_summary.uncompressed_bytes
        && input_uncompressed_sha256 == write_summary.uncompressed_sha256;

    let report = RoundTripReport {
        version,
        block_num,
        input_uncompressed_bytes,
        output_uncompressed_bytes: write_summary.uncompressed_bytes,
        input_uncompressed_sha256,
        output_uncompressed_sha256: write_summary.uncompressed_sha256,
        standard_sections_roundtripped: standard_seen.len(),
        unknown_sections_passthrough,
        total_logical_rows,
        byte_identical,
        sections,
    };

    Ok((inner_writer, report))
}

fn roundtrip_multi_row_section<W: Write>(
    section: SnapshotSection,
    declared_rows: u64,
    stream: &mut crate::stream::SectionStream<'_, '_>,
    sec_w: &mut StreamingSectionWriter<'_, W>,
) -> Result<u64, SnapshotError> {
    let mut logical_rows = 0u64;
    match section {
        SnapshotSection::Account => {
            for _ in 0..declared_rows {
                let row = stream.read_account_row()?;
                sec_w.write_account_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::AccountMetadata => {
            for _ in 0..declared_rows {
                let row = stream.read_account_metadata_row()?;
                sec_w.write_account_metadata_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::AccountRamCorrection => {
            for _ in 0..declared_rows {
                let row = stream.read_account_ram_correction_row()?;
                sec_w.write_account_ram_correction_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::BlockSummary => {
            for _ in 0..declared_rows {
                let row = stream.read_block_summary_row()?;
                sec_w.write_block_summary_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::Transaction => {
            for _ in 0..declared_rows {
                let row = stream.read_transaction_row()?;
                sec_w.write_transaction_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::GeneratedTransaction => {
            for _ in 0..declared_rows {
                let row = stream.read_generated_transaction_row()?;
                sec_w.write_generated_transaction_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::TableId => {
            for _ in 0..declared_rows {
                let row = stream.read_table_id_row()?;
                sec_w.write_table_id_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::Code => {
            for _ in 0..declared_rows {
                let row = stream.read_code_row()?;
                sec_w.write_code_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::KeyValue => {
            while stream.remaining() > 0 {
                let tid = stream.read_i64("key_value.table_id")?;
                let count = stream.read_varuint32("key_value.chunk_count")?;
                if count == 0 {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!("empty contract chunk (count == 0) for table_id {tid}"),
                    });
                }
                sec_w.begin_contract_chunk(tid, count)?;
                for _ in 0..count {
                    let row = stream.read_key_value_row(tid)?;
                    sec_w.write_key_value_row(&row)?;
                    logical_rows += 1;
                }
            }
        }
        SnapshotSection::Index64 => {
            while stream.remaining() > 0 {
                let tid = stream.read_i64("index64.table_id")?;
                let count = stream.read_varuint32("index64.chunk_count")?;
                if count == 0 {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!("empty contract chunk (count == 0) for table_id {tid}"),
                    });
                }
                sec_w.begin_contract_chunk(tid, count)?;
                for _ in 0..count {
                    let row = stream.read_index64_row(tid)?;
                    sec_w.write_index64_row(&row)?;
                    logical_rows += 1;
                }
            }
        }
        SnapshotSection::Index128 => {
            while stream.remaining() > 0 {
                let tid = stream.read_i64("index128.table_id")?;
                let count = stream.read_varuint32("index128.chunk_count")?;
                if count == 0 {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!("empty contract chunk (count == 0) for table_id {tid}"),
                    });
                }
                sec_w.begin_contract_chunk(tid, count)?;
                for _ in 0..count {
                    let row = stream.read_index128_row(tid)?;
                    sec_w.write_index128_row(&row)?;
                    logical_rows += 1;
                }
            }
        }
        SnapshotSection::Index256 => {
            while stream.remaining() > 0 {
                let tid = stream.read_i64("index256.table_id")?;
                let count = stream.read_varuint32("index256.chunk_count")?;
                if count == 0 {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!("empty contract chunk (count == 0) for table_id {tid}"),
                    });
                }
                sec_w.begin_contract_chunk(tid, count)?;
                for _ in 0..count {
                    let row = stream.read_index256_row(tid)?;
                    sec_w.write_index256_row(&row)?;
                    logical_rows += 1;
                }
            }
        }
        SnapshotSection::IndexDouble => {
            while stream.remaining() > 0 {
                let tid = stream.read_i64("index_double.table_id")?;
                let count = stream.read_varuint32("index_double.chunk_count")?;
                if count == 0 {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!("empty contract chunk (count == 0) for table_id {tid}"),
                    });
                }
                sec_w.begin_contract_chunk(tid, count)?;
                for _ in 0..count {
                    let row = stream.read_index_double_row(tid)?;
                    sec_w.write_index_double_row(&row)?;
                    logical_rows += 1;
                }
            }
        }
        SnapshotSection::IndexLongDouble => {
            while stream.remaining() > 0 {
                let tid = stream.read_i64("index_long_double.table_id")?;
                let count = stream.read_varuint32("index_long_double.chunk_count")?;
                if count == 0 {
                    return Err(SnapshotError::MalformedSection {
                        section: section.section_name().to_owned(),
                        detail: format!("empty contract chunk (count == 0) for table_id {tid}"),
                    });
                }
                sec_w.begin_contract_chunk(tid, count)?;
                for _ in 0..count {
                    let row = stream.read_index_long_double_row(tid)?;
                    sec_w.write_index_long_double_row(&row)?;
                    logical_rows += 1;
                }
            }
        }
        SnapshotSection::Permission => {
            for _ in 0..declared_rows {
                let raw = stream.read_permission_row_raw()?;
                sec_w.write_permission_row_raw(&raw)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::PermissionLink => {
            for _ in 0..declared_rows {
                let row = stream.read_permission_link_row()?;
                sec_w.write_permission_link_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::ResourceLimits => {
            for _ in 0..declared_rows {
                let row = stream.read_resource_limits_row()?;
                sec_w.write_resource_limits_row(&row)?;
                logical_rows += 1;
            }
        }
        SnapshotSection::ResourceUsage => {
            for _ in 0..declared_rows {
                let row = stream.read_resource_usage_row()?;
                sec_w.write_resource_usage_row(&row)?;
                logical_rows += 1;
            }
        }
        _ => unreachable!("singleton section handled before roundtrip_multi_row_section"),
    }
    Ok(logical_rows)
}

fn checked_trailing<'a>(
    section_name: &str,
    payload: &'a [u8],
    consumed: usize,
    options: RoundTripOptions,
) -> Result<&'a [u8], SnapshotError> {
    if consumed >= payload.len() {
        return Ok(&[]);
    }
    let rem = &payload[consumed..];
    if !options.allow_trailing_bytes {
        return Err(SnapshotError::MalformedSection {
            section: section_name.to_owned(),
            detail: format!("unexpected {} trailing bytes after decode", rem.len()),
        });
    }
    Ok(rem)
}

fn encode_chunked<T>(
    rows: &[T],
    table_id_of: impl Fn(&T) -> i64,
    mut encode_row: impl FnMut(&mut BinWriter, &T),
) -> (u64, Vec<u8>) {
    let mut w = BinWriter::new();
    let mut section_rows = 0u64;
    let mut i = 0usize;
    while i < rows.len() {
        let tid = table_id_of(&rows[i]);
        let start = i;
        while i < rows.len() && table_id_of(&rows[i]) == tid {
            i += 1;
        }
        let group = &rows[start..i];
        w.write_i64(tid);
        w.write_varuint32(u32::try_from(group.len()).expect("chunk count fits u32"));
        for row in group {
            encode_row(&mut w, row);
        }
        section_rows += 2 + group.len() as u64;
    }
    (section_rows, w.into_bytes())
}

fn write_varuint32_vec(out: &mut Vec<u8>, mut v: u32) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

fn write_varuint32_slice(out: &mut [u8], mut v: u32) -> usize {
    let mut idx = 0usize;
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
            out[idx] = b;
            idx += 1;
        } else {
            out[idx] = b;
            idx += 1;
            break;
        }
    }
    idx
}

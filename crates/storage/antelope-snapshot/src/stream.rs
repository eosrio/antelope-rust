//! True zero-section-buffer streaming reader for Spring v8 portable snapshots
//! (`.bin`, `.bin.gz`, `.bin.zst`, and in-memory byte buffers).
//!
//! Unlike whole-section readers that buffer an entire 750+ MiB `key_value_object`
//! payload into RAM, [`SectionStream`] reads directly from a buffered `io::Read`
//! with strict per-section byte bounds and reusable scratch buffers.

use std::fs::File;
use std::io::{self, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};

use antelope_primitives::{WirePublicKey, WireWebAuthnPublicKey};
use flate2::read::GzDecoder;
use hyperion_snapshot::types::{
    AccountMetadataRow, AccountRamCorrectionRow, AccountRow, BlockSummaryRow, ChainSnapshotHeader,
    CodeRow, GeneratedTransactionRow, Index64Row, Index128Row, Index256Row, IndexDoubleRow,
    IndexLongDoubleRow, KeyValueRow, PermissionLevel, PermissionLevelWeight, PermissionLinkRow,
    ResourceLimitsRow, ResourceUsageRow, TableIdRow, TransactionRow, UsageAccumulator, WaitWeight,
};
use hyperion_snapshot::{BinReader, FILE_FORMAT_VERSION, MAGIC, MAX_SIZE_OF_BYTE_ARRAYS};
use ruzstd::decoding::StreamingDecoder;
use sha2::{Digest, Sha256};

use crate::{SnapshotError, SnapshotSection, SnapshotVersion};

const IO_BUF_CAPACITY: usize = 256 * 1024;
const CHUNK_SCRATCH_LEN: usize = 64 * 1024;
const SINGLETON_MAX_BYTES: usize = MAX_SIZE_OF_BYTE_ARRAYS;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Typed authority key weight entry supporting all Spring core (`K1`/`R1`/`WebAuthn`
/// with raw non-UTF-8 `rpid: Vec<u8>`) and wallet fork (`EM`/`ED`/`TR`) public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotKeyWeight {
    /// Decoded lossless wire public key (`K1`, `R1`, `WebAuthn`, `Em`, `Ed`, or `Tr`).
    pub key: WirePublicKey,
    /// Authority key weight.
    pub weight: u16,
}

/// Typed `eosio::chain::authority` decoded from a Spring v8 snapshot without UTF-8 `rpid`
/// restrictions or fork key-type rejections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotAuthority {
    /// Required signature/account/wait weight threshold.
    pub threshold: u32,
    /// Public key weights (supports raw non-UTF-8 WebAuthn `rpid` and `EM`/`ED`/`TR` keys).
    pub keys: Vec<SnapshotKeyWeight>,
    /// Delegated permission level weights.
    pub accounts: Vec<PermissionLevelWeight>,
    /// Delay wait weights.
    pub waits: Vec<WaitWeight>,
}

/// Typed `eosio::chain::permission_object` row decoded from a Spring v8 snapshot (including
/// inlined `last_used` and lossless [`SnapshotAuthority`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPermissionRow {
    /// Parent permission name (`0` for root `owner`).
    pub parent: u64,
    /// Owning account name.
    pub owner: u64,
    /// Permission name.
    pub name: u64,
    /// Last updated timestamp (microseconds).
    pub last_updated: i64,
    /// Inlined `permission_usage_object.last_used` timestamp (microseconds).
    pub last_used: i64,
    /// Lossless decoded permission authority.
    pub auth: SnapshotAuthority,
}

/// Input source for portable snapshot inspection and comparison.
#[derive(Debug, Clone, Copy)]
pub enum SnapshotSource<'a> {
    /// Filesystem path to a `.bin`, `.bin.gz`, or `.bin.zst` snapshot.
    Path(&'a Path),
    /// In-memory snapshot bytes (raw `.bin`, gzip, or zstd — auto-detected by magic).
    Bytes(&'a [u8]),
}

/// Owned snapshot source descriptor usable as [`crate::LogicalSnapshotComparator::Source`].
#[derive(Debug, Clone)]
pub enum OwnedSnapshotSource {
    /// Filesystem path to a `.bin`, `.bin.gz`, or `.bin.zst` snapshot.
    Path(PathBuf),
    /// In-memory snapshot bytes (raw `.bin`, gzip, or zstd — auto-detected by magic).
    Bytes(Vec<u8>),
}

impl OwnedSnapshotSource {
    /// Borrows this owned descriptor as a [`SnapshotSource`].
    #[must_use]
    pub fn as_source(&self) -> SnapshotSource<'_> {
        match self {
            Self::Path(p) => SnapshotSource::Path(p.as_path()),
            Self::Bytes(b) => SnapshotSource::Bytes(b.as_slice()),
        }
    }
}

impl From<PathBuf> for OwnedSnapshotSource {
    fn from(path: PathBuf) -> Self {
        Self::Path(path)
    }
}

impl From<Vec<u8>> for OwnedSnapshotSource {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

impl<'a> From<&'a Path> for SnapshotSource<'a> {
    fn from(path: &'a Path) -> Self {
        Self::Path(path)
    }
}

impl<'a> From<&'a PathBuf> for SnapshotSource<'a> {
    fn from(path: &'a PathBuf) -> Self {
        Self::Path(path.as_path())
    }
}

impl<'a> From<&'a [u8]> for SnapshotSource<'a> {
    fn from(bytes: &'a [u8]) -> Self {
        Self::Bytes(bytes)
    }
}

impl<'a> From<&'a Vec<u8>> for SnapshotSource<'a> {
    fn from(bytes: &'a Vec<u8>) -> Self {
        Self::Bytes(bytes.as_slice())
    }
}

/// Optional transparent SHA-256 wrapper over an uncompressed snapshot byte stream.
pub struct StreamReader<'a> {
    inner: Box<dyn Read + 'a>,
    raw_hasher: Option<Sha256>,
    bytes_read: u64,
}

impl<'a> StreamReader<'a> {
    /// Opens a streaming reader over `source`, automatically handling raw `.bin`,
    /// `.gz`/gzip, and `.zst`/zstd decompression.
    pub fn open(
        source: SnapshotSource<'a>,
        compute_raw_sha256: bool,
    ) -> Result<Self, SnapshotError> {
        let inner: Box<dyn Read + 'a> = match source {
            SnapshotSource::Path(path) => {
                let mut file = File::open(path)
                    .map_err(|e| SnapshotError::Io(format!("open '{}': {e}", path.display())))?;
                let mut magic = [0u8; 4];
                let n = read_prefix(&mut file, &mut magic)
                    .map_err(|e| SnapshotError::Io(format!("peek '{}': {e}", path.display())))?;
                let chained = Cursor::new(magic[..n].to_vec()).chain(file);
                let buffered = BufReader::with_capacity(IO_BUF_CAPACITY, chained);
                wrap_decompressor_by_magic_or_ext(buffered, &magic[..n], Some(path))?
            }
            SnapshotSource::Bytes(bytes) => {
                let prefix_len = bytes.len().min(4);
                let cursor = Cursor::new(bytes);
                wrap_decompressor_by_magic_or_ext(cursor, &bytes[..prefix_len], None)?
            }
        };

        Ok(Self {
            inner,
            raw_hasher: compute_raw_sha256.then(Sha256::new),
            bytes_read: 0,
        })
    }

    /// Total uncompressed bytes read so far.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Finalizes the optional raw uncompressed stream `SHA-256`.
    #[must_use]
    pub fn finalize_raw_sha256(self) -> Option<[u8; 32]> {
        self.raw_hasher.map(|h| h.finalize().into())
    }
}

impl Read for StreamReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.bytes_read += n as u64;
            if let Some(h) = self.raw_hasher.as_mut() {
                h.update(&buf[..n]);
            }
        }
        Ok(n)
    }
}

fn read_prefix(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn wrap_decompressor_by_magic_or_ext<'a, R: Read + 'a>(
    reader: R,
    magic: &[u8],
    path: Option<&Path>,
) -> Result<Box<dyn Read + 'a>, SnapshotError> {
    let ext = path
        .and_then(|p| p.extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    let is_zstd = magic.len() >= 4 && magic[..4] == ZSTD_MAGIC
        || matches!(ext.as_deref(), Some("zst" | "zstd"));
    let is_gzip = magic.len() >= 2 && magic[..2] == GZIP_MAGIC
        || matches!(ext.as_deref(), Some("gz" | "gzip"));

    if is_zstd {
        let dec = StreamingDecoder::new(reader)
            .map_err(|e| SnapshotError::Io(format!("zstd decoder init failed: {e}")))?;
        Ok(Box::new(BufReader::with_capacity(IO_BUF_CAPACITY, dec)))
    } else if is_gzip {
        Ok(Box::new(BufReader::with_capacity(
            IO_BUF_CAPACITY,
            GzDecoder::new(reader),
        )))
    } else {
        Ok(Box::new(reader))
    }
}

/// Parsed outer frame metadata for one section in a Spring v8 portable snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SectionFrame {
    /// Raw section name string from the snapshot frame.
    pub name: String,
    /// Recognized standard Spring v8 section, or `None` for fork-specific extensions.
    pub kind: Option<SnapshotSection>,
    /// Row count declared in the snapshot section header.
    pub rows: u64,
    /// Payload byte length following the NUL-terminated section name.
    pub payload_len: u64,
    /// Uncompressed byte offset where the section payload starts.
    pub payload_offset: u64,
}

/// Forward-only framed reader over an uncompressed snapshot stream.
pub struct SnapshotFrameReader<'a> {
    reader: StreamReader<'a>,
    version: SnapshotVersion,
    eof: bool,
}

impl<'a> SnapshotFrameReader<'a> {
    /// Opens `source`, validates magic, file format version, and the mandatory
    /// `eosio::chain::chain_snapshot_header` section (rejecting `<= 7`, especially v7).
    pub fn open(
        source: SnapshotSource<'a>,
        compute_raw_sha256: bool,
    ) -> Result<Self, SnapshotError> {
        Self::open_version(source, compute_raw_sha256, SnapshotVersion::V8)
    }

    pub(crate) fn open_version(
        source: SnapshotSource<'a>,
        compute_raw_sha256: bool,
        version: SnapshotVersion,
    ) -> Result<Self, SnapshotError> {
        let mut this = Self {
            reader: StreamReader::open(source, compute_raw_sha256)?,
            version,
            eof: false,
        };

        let magic = this.read_u32_exact("snapshot magic")?;
        if magic != MAGIC {
            return Err(SnapshotError::MalformedSection {
                section: "<file-header>".to_owned(),
                detail: format!("invalid snapshot magic 0x{magic:08x} (expected 0x{MAGIC:08x})"),
            });
        }
        let file_fmt = this.read_u32_exact("file format version")?;
        if file_fmt != FILE_FORMAT_VERSION {
            return Err(SnapshotError::MalformedSection {
                section: "<file-header>".to_owned(),
                detail: format!(
                    "unsupported file format version {file_fmt} (expected {FILE_FORMAT_VERSION})"
                ),
            });
        }

        let header = this.next_section()?.ok_or(SnapshotError::MissingSection(
            SnapshotSection::ChainSnapshotHeader.section_name(),
        ))?;
        if header.kind != Some(SnapshotSection::ChainSnapshotHeader) {
            return Err(SnapshotError::MissingSection(
                SnapshotSection::ChainSnapshotHeader.section_name(),
            ));
        }
        if header.rows != 1 {
            return Err(SnapshotError::MalformedSection {
                section: header.name,
                detail: format!("expected 1 header row, found {}", header.rows),
            });
        }
        let payload = {
            let mut s = this.section_stream(&header);
            s.read_all_bounded(64)?
        };
        let mut br = BinReader::new(&payload);
        let snap_hdr =
            ChainSnapshotHeader::decode(&mut br).map_err(|e| SnapshotError::MalformedSection {
                section: header.name.clone(),
                detail: e.to_string(),
            })?;
        if !br.is_empty() {
            return Err(SnapshotError::MalformedSection {
                section: header.name,
                detail: format!(
                    "unexpected {} trailing bytes in chain_snapshot_header",
                    br.remaining()
                ),
            });
        }

        match version {
            SnapshotVersion::V8 => {
                SnapshotVersion::from_u32(snap_hdr.version)?;
            }
            SnapshotVersion::V6 if snap_hdr.version != version.as_u32() => {
                return Err(SnapshotError::UnsupportedVersion {
                    found: snap_hdr.version,
                    reason: "expected a native Leap v6 reference",
                });
            }
            SnapshotVersion::V6 => {}
        }
        Ok(this)
    }

    /// Validated source snapshot schema version.
    #[must_use]
    pub const fn version(&self) -> SnapshotVersion {
        self.version
    }

    /// Total uncompressed bytes read from the stream so far.
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        self.reader.bytes_read()
    }

    /// Consumes the reader and returns `(uncompressed_bytes, optional_raw_sha256)`.
    #[must_use]
    pub fn finish(self) -> (u64, Option<[u8; 32]>) {
        let bytes = self.reader.bytes_read();
        let hash = self.reader.finalize_raw_sha256();
        (bytes, hash)
    }

    /// Reads the next section frame header, or `Ok(None)` at the end marker (`u64::MAX`).
    pub fn next_section(&mut self) -> Result<Option<SectionFrame>, SnapshotError> {
        if self.eof {
            return Ok(None);
        }
        let frame_start = self.reader.bytes_read();
        let size = self.read_u64_exact("section size")?;
        if size == u64::MAX {
            self.eof = true;
            return Ok(None);
        }
        if size < 8 {
            return Err(SnapshotError::MalformedSection {
                section: format!("@offset:{frame_start}"),
                detail: format!("section size {size} < 8"),
            });
        }
        let rows = self.read_u64_exact("section row count")?;
        let name = self.read_cstr_bounded(frame_start, size - 8)?;
        let header_bytes = 8u64 + name.len() as u64 + 1;
        if size < header_bytes {
            return Err(SnapshotError::MalformedSection {
                section: name,
                detail: format!("section size {size} < header bytes {header_bytes}"),
            });
        }
        let payload_len = size - header_bytes;
        let kind = SnapshotSection::from_section_name(&name);
        Ok(Some(SectionFrame {
            name,
            kind,
            rows,
            payload_len,
            payload_offset: self.reader.bytes_read(),
        }))
    }

    /// Returns a strictly bounded [`SectionStream`] for consuming `frame.payload_len` bytes.
    pub fn section_stream<'b>(&'b mut self, frame: &'b SectionFrame) -> SectionStream<'b, 'a> {
        SectionStream {
            reader: &mut self.reader,
            section_name: &frame.name,
            remaining: frame.payload_len,
            section_hasher: None,
        }
    }

    /// Returns a strictly bounded [`SectionStream`] that also computes a streaming
    /// `SHA-256` digest of all input payload bytes read from this section.
    pub fn section_stream_hashed<'b>(
        &'b mut self,
        frame: &'b SectionFrame,
    ) -> SectionStream<'b, 'a> {
        SectionStream {
            reader: &mut self.reader,
            section_name: &frame.name,
            remaining: frame.payload_len,
            section_hasher: Some(Sha256::new()),
        }
    }

    fn read_u32_exact(&mut self, ctx: &'static str) -> Result<u32, SnapshotError> {
        let mut b = [0u8; 4];
        self.reader
            .read_exact(&mut b)
            .map_err(|e| SnapshotError::Io(format!("{ctx}: {e}")))?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64_exact(&mut self, ctx: &'static str) -> Result<u64, SnapshotError> {
        let mut b = [0u8; 8];
        self.reader
            .read_exact(&mut b)
            .map_err(|e| SnapshotError::Io(format!("{ctx}: {e}")))?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_cstr_bounded(
        &mut self,
        frame_start: u64,
        max_bytes: u64,
    ) -> Result<String, SnapshotError> {
        let cap = usize::try_from(max_bytes.min(512)).unwrap_or(512);
        let mut bytes = Vec::with_capacity(cap);
        let mut read = 0u64;
        loop {
            if read >= max_bytes {
                return Err(SnapshotError::MalformedSection {
                    section: format!("@offset:{frame_start}"),
                    detail: "unterminated section name exceeded declared section size".to_owned(),
                });
            }
            let mut b = [0u8; 1];
            self.reader
                .read_exact(&mut b)
                .map_err(|e| SnapshotError::Io(format!("section name: {e}")))?;
            read += 1;
            if b[0] == 0 {
                break;
            }
            bytes.push(b[0]);
        }
        String::from_utf8(bytes).map_err(|_| SnapshotError::MalformedSection {
            section: format!("@offset:{frame_start}"),
            detail: "section name is not valid UTF-8".to_owned(),
        })
    }
}

/// Strictly bounded streaming cursor over one snapshot section's payload bytes.
pub struct SectionStream<'b, 'a> {
    reader: &'b mut StreamReader<'a>,
    section_name: &'b str,
    remaining: u64,
    section_hasher: Option<Sha256>,
}

impl SectionStream<'_, '_> {
    /// Unread payload bytes remaining in this section.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Consumes this stream and returns its per-section input `SHA-256` digest when opened
    /// via [`SnapshotFrameReader::section_stream_hashed`].
    #[must_use]
    pub fn finish_section_hash(self) -> Option<[u8; 32]> {
        self.section_hasher.map(|h| h.finalize().into())
    }

    /// Reads exactly `buf.len()` bytes from this section.
    pub fn read_exact(&mut self, buf: &mut [u8], ctx: &'static str) -> Result<(), SnapshotError> {
        let need = buf.len() as u64;
        if need > self.remaining {
            return Err(SnapshotError::MalformedSection {
                section: self.section_name.to_owned(),
                detail: format!(
                    "unexpected end of section while reading {ctx} (need {need} bytes, remaining {})",
                    self.remaining
                ),
            });
        }
        self.reader
            .read_exact(buf)
            .map_err(|e| SnapshotError::Io(format!("{}:{ctx}: {e}", self.section_name)))?;
        self.remaining -= need;
        if let Some(h) = self.section_hasher.as_mut() {
            h.update(buf);
        }
        Ok(())
    }

    /// Reads a fixed-size byte array.
    pub fn read_array<const N: usize>(
        &mut self,
        ctx: &'static str,
    ) -> Result<[u8; N], SnapshotError> {
        let mut buf = [0u8; N];
        self.read_exact(&mut buf, ctx)?;
        Ok(buf)
    }

    /// Reads one `u8`.
    pub fn read_u8(&mut self, ctx: &'static str) -> Result<u8, SnapshotError> {
        Ok(self.read_array::<1>(ctx)?[0])
    }

    /// Reads a little-endian `u16`.
    pub fn read_u16(&mut self, ctx: &'static str) -> Result<u16, SnapshotError> {
        Ok(u16::from_le_bytes(self.read_array::<2>(ctx)?))
    }

    /// Reads a little-endian `u32`.
    pub fn read_u32(&mut self, ctx: &'static str) -> Result<u32, SnapshotError> {
        Ok(u32::from_le_bytes(self.read_array::<4>(ctx)?))
    }

    /// Reads a little-endian `u64`.
    pub fn read_u64(&mut self, ctx: &'static str) -> Result<u64, SnapshotError> {
        Ok(u64::from_le_bytes(self.read_array::<8>(ctx)?))
    }

    /// Reads a little-endian `i64`.
    pub fn read_i64(&mut self, ctx: &'static str) -> Result<i64, SnapshotError> {
        Ok(i64::from_le_bytes(self.read_array::<8>(ctx)?))
    }

    /// Reads an `fc::unsigned_int` (`varuint32`).
    pub fn read_varuint32(&mut self, ctx: &'static str) -> Result<u32, SnapshotError> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.read_u8(ctx)?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return u32::try_from(value).map_err(|_| SnapshotError::MalformedSection {
                    section: self.section_name.to_owned(),
                    detail: format!("varuint32 overflow in {ctx}"),
                });
            }
            shift += 7;
            if shift >= 35 {
                return Err(SnapshotError::MalformedSection {
                    section: self.section_name.to_owned(),
                    detail: format!("varuint32 exceeded 5 bytes in {ctx}"),
                });
            }
        }
    }

    /// Reads a length-prefixed byte vector into a reusable `buf` (cleared first),
    /// enforcing Spring's `MAX_SIZE_OF_BYTE_ARRAYS` bound and reading incrementally
    /// so forged length prefixes on short/truncated inputs never trigger huge upfront allocations.
    pub fn read_bytes_into(
        &mut self,
        buf: &mut Vec<u8>,
        ctx: &'static str,
    ) -> Result<(), SnapshotError> {
        let len = self.read_varuint32(ctx)? as usize;
        if len > MAX_SIZE_OF_BYTE_ARRAYS {
            return Err(SnapshotError::MalformedSection {
                section: self.section_name.to_owned(),
                detail: format!("{ctx} length {len} exceeds MAX_SIZE_OF_BYTE_ARRAYS"),
            });
        }
        if (len as u64) > self.remaining {
            return Err(SnapshotError::MalformedSection {
                section: self.section_name.to_owned(),
                detail: format!(
                    "unexpected end of section while reading {ctx} (need {len} bytes, remaining {})",
                    self.remaining
                ),
            });
        }
        buf.clear();
        if len <= CHUNK_SCRATCH_LEN {
            buf.resize(len, 0);
            return self.read_exact(buf, ctx);
        }
        let mut scratch = [0u8; CHUNK_SCRATCH_LEN];
        let mut left = len;
        while left > 0 {
            let chunk = left.min(CHUNK_SCRATCH_LEN);
            self.read_exact(&mut scratch[..chunk], ctx)?;
            buf.extend_from_slice(&scratch[..chunk]);
            left -= chunk;
        }
        Ok(())
    }

    /// Streams an `eosio::chain::authority` directly into a canonical byte buffer
    /// (validating every `PublicKey` variant tag and length bound) without per-row
    /// heap allocations.
    pub fn read_authority_canonical_into(
        &mut self,
        out: &mut Vec<u8>,
        tmp: &mut Vec<u8>,
    ) -> Result<(), SnapshotError> {
        out.clear();
        // threshold: u32
        let threshold = self.read_u32("authority.threshold")?;
        out.extend_from_slice(&threshold.to_le_bytes());

        // keys: Vec<KeyWeight>
        let keys_len = self.read_varuint32("authority.keys.len")?;
        out.extend_from_slice(&keys_len.to_le_bytes());
        for _ in 0..keys_len {
            let pk_kind = self.read_varuint32("public_key.variant")?;
            out.extend_from_slice(&pk_kind.to_le_bytes());
            match pk_kind {
                // 0 = K1 (33B), 1 = R1 (33B), 3 = Alcor EM (33B compressed secp256k1),
                // 10 = TR (33B compressed secp256k1)
                0 | 1 | 3 | 10 => {
                    let pt = self.read_array::<33>("public_key.point")?;
                    out.extend_from_slice(&pt);
                }
                2 => {
                    let pt = self.read_array::<33>("public_key.wa.point")?;
                    let up = self.read_u8("public_key.wa.user_presence")?;
                    self.read_bytes_into(tmp, "public_key.wa.rpid")?;
                    if tmp.is_empty() {
                        return Err(SnapshotError::MalformedSection {
                            section: self.section_name.to_owned(),
                            detail: "webauthn pubkey must have non empty rpid".to_owned(),
                        });
                    }
                    out.extend_from_slice(&pt);
                    out.push(up);
                    out.extend_from_slice(&(tmp.len() as u32).to_le_bytes());
                    out.extend_from_slice(tmp);
                }
                // 4 = Alcor ED (32B Ed25519 Solana/Phantom public key)
                4 => {
                    let pt = self.read_array::<32>("public_key.ed")?;
                    out.extend_from_slice(&pt);
                }
                other => {
                    return Err(SnapshotError::MalformedSection {
                        section: self.section_name.to_owned(),
                        detail: format!("unknown public_key variant {other}"),
                    });
                }
            }
            let weight = self.read_u16("key_weight.weight")?;
            out.extend_from_slice(&weight.to_le_bytes());
        }

        // accounts: Vec<PermissionLevelWeight> (each 18 bytes: actor u64 + perm u64 + weight u16)
        let accounts_len = self.read_varuint32("authority.accounts.len")?;
        out.extend_from_slice(&accounts_len.to_le_bytes());
        for _ in 0..accounts_len {
            let entry = self.read_array::<18>("permission_level_weight")?;
            out.extend_from_slice(&entry);
        }

        // waits: Vec<WaitWeight> (each 6 bytes: wait_sec u32 + weight u16)
        let waits_len = self.read_varuint32("authority.waits.len")?;
        out.extend_from_slice(&waits_len.to_le_bytes());
        for _ in 0..waits_len {
            let entry = self.read_array::<6>("wait_weight")?;
            out.extend_from_slice(&entry);
        }

        Ok(())
    }

    /// Reads all remaining bytes in this section, capped at `max_len` (for singletons),
    /// growing incrementally in bounded chunks so truncated streams cannot trigger upfront OOM.
    pub fn read_all_bounded(&mut self, max_len: usize) -> Result<Vec<u8>, SnapshotError> {
        let len = usize::try_from(self.remaining).map_err(|_| SnapshotError::MalformedSection {
            section: self.section_name.to_owned(),
            detail: format!("section payload {} overflows usize", self.remaining),
        })?;
        if len > max_len {
            return Err(SnapshotError::MalformedSection {
                section: self.section_name.to_owned(),
                detail: format!("section payload {len} exceeds singleton bound {max_len}"),
            });
        }
        let mut buf = Vec::with_capacity(len.min(CHUNK_SCRATCH_LEN));
        let mut scratch = [0u8; CHUNK_SCRATCH_LEN];
        let mut left = len;
        while left > 0 {
            let chunk = left.min(CHUNK_SCRATCH_LEN);
            self.read_exact(&mut scratch[..chunk], "singleton payload")?;
            buf.extend_from_slice(&scratch[..chunk]);
            left -= chunk;
        }
        Ok(buf)
    }

    /// Reads all remaining bytes of a singleton section (up to `MAX_SIZE_OF_BYTE_ARRAYS`).
    pub fn read_singleton_payload(&mut self) -> Result<Vec<u8>, SnapshotError> {
        self.read_all_bounded(SINGLETON_MAX_BYTES)
    }

    /// Streams all remaining bytes directly into a `SHA-256` hasher using a fixed
    /// 64 KiB buffer (zero large allocations; ideal for unknown fork sections and
    /// trailing extension bytes).
    pub fn hash_remaining(&mut self) -> Result<(u64, [u8; 32]), SnapshotError> {
        let total = self.remaining;
        let mut hasher = Sha256::new();
        let mut scratch = [0u8; CHUNK_SCRATCH_LEN];
        while self.remaining > 0 {
            let n = usize::try_from(self.remaining.min(CHUNK_SCRATCH_LEN as u64))
                .unwrap_or(CHUNK_SCRATCH_LEN);
            self.read_exact(&mut scratch[..n], "hash remaining section")?;
            hasher.update(&scratch[..n]);
        }
        Ok((total, hasher.finalize().into()))
    }

    /// Skips all remaining bytes of this section without allocating a payload buffer.
    pub fn skip_remaining(&mut self) -> Result<(), SnapshotError> {
        let mut scratch = [0u8; CHUNK_SCRATCH_LEN];
        while self.remaining > 0 {
            let n = usize::try_from(self.remaining.min(CHUNK_SCRATCH_LEN as u64))
                .unwrap_or(CHUNK_SCRATCH_LEN);
            self.read_exact(&mut scratch[..n], "skip section")?;
        }
        Ok(())
    }

    /// Streams all remaining bytes into `sink` in fixed 64 KiB chunks (used strictly for
    /// fork-specific unknown sections and trailing fork extension bytes).
    pub fn copy_remaining_to(
        &mut self,
        mut on_chunk: impl FnMut(&[u8]) -> Result<(), SnapshotError>,
    ) -> Result<u64, SnapshotError> {
        let total = self.remaining;
        let mut scratch = [0u8; CHUNK_SCRATCH_LEN];
        while self.remaining > 0 {
            let n = usize::try_from(self.remaining.min(CHUNK_SCRATCH_LEN as u64))
                .unwrap_or(CHUNK_SCRATCH_LEN);
            self.read_exact(&mut scratch[..n], "copy remaining section")?;
            on_chunk(&scratch[..n])?;
        }
        Ok(total)
    }

    /// Reads a little-endian `u128`.
    pub fn read_u128(&mut self, ctx: &'static str) -> Result<u128, SnapshotError> {
        Ok(u128::from_le_bytes(self.read_array::<16>(ctx)?))
    }

    /// Reads a length-prefixed byte vector bounded by `MAX_SIZE_OF_BYTE_ARRAYS`.
    pub fn read_bytes(&mut self, ctx: &'static str) -> Result<Vec<u8>, SnapshotError> {
        let mut buf = Vec::new();
        self.read_bytes_into(&mut buf, ctx)?;
        Ok(buf)
    }

    /// Reads a length-prefixed UTF-8 string bounded by `MAX_SIZE_OF_BYTE_ARRAYS`.
    pub fn read_string(&mut self, ctx: &'static str) -> Result<String, SnapshotError> {
        let bytes = self.read_bytes(ctx)?;
        String::from_utf8(bytes).map_err(|_| SnapshotError::MalformedSection {
            section: self.section_name.to_owned(),
            detail: format!("invalid UTF-8 in {ctx}"),
        })
    }

    /// Decodes one typed [`AccountRow`] directly from the stream.
    pub fn read_account_row(&mut self) -> Result<AccountRow, SnapshotError> {
        Ok(AccountRow {
            name: self.read_u64("account.name")?,
            creation_date: self.read_u32("account.creation_date")?,
            abi: self.read_bytes("account.abi")?,
        })
    }

    /// Decodes one typed [`AccountMetadataRow`] directly from the stream.
    pub fn read_account_metadata_row(&mut self) -> Result<AccountMetadataRow, SnapshotError> {
        Ok(AccountMetadataRow {
            name: self.read_u64("account_metadata.name")?,
            recv_sequence: self.read_u64("account_metadata.recv_sequence")?,
            auth_sequence: self.read_u64("account_metadata.auth_sequence")?,
            code_sequence: self.read_u64("account_metadata.code_sequence")?,
            abi_sequence: self.read_u64("account_metadata.abi_sequence")?,
            code_hash: self.read_array::<32>("account_metadata.code_hash")?,
            last_code_update: self.read_i64("account_metadata.last_code_update")?,
            flags: self.read_u32("account_metadata.flags")?,
            vm_type: self.read_u8("account_metadata.vm_type")?,
            vm_version: self.read_u8("account_metadata.vm_version")?,
        })
    }

    /// Decodes one typed [`AccountRamCorrectionRow`] directly from the stream.
    pub fn read_account_ram_correction_row(
        &mut self,
    ) -> Result<AccountRamCorrectionRow, SnapshotError> {
        Ok(AccountRamCorrectionRow {
            name: self.read_u64("account_ram_correction.name")?,
            ram_correction: self.read_u64("account_ram_correction.ram_correction")?,
        })
    }

    /// Decodes one typed [`BlockSummaryRow`] directly from the stream.
    pub fn read_block_summary_row(&mut self) -> Result<BlockSummaryRow, SnapshotError> {
        Ok(BlockSummaryRow {
            block_id: self.read_array::<32>("block_summary.block_id")?,
        })
    }

    /// Decodes one typed [`TransactionRow`] directly from the stream.
    pub fn read_transaction_row(&mut self) -> Result<TransactionRow, SnapshotError> {
        Ok(TransactionRow {
            expiration: self.read_u32("transaction_object.expiration")?,
            trx_id: self.read_array::<32>("transaction_object.trx_id")?,
        })
    }

    /// Decodes one typed [`GeneratedTransactionRow`] directly from the stream.
    pub fn read_generated_transaction_row(
        &mut self,
    ) -> Result<GeneratedTransactionRow, SnapshotError> {
        Ok(GeneratedTransactionRow {
            trx_id: self.read_array::<32>("generated_transaction.trx_id")?,
            sender: self.read_u64("generated_transaction.sender")?,
            sender_id: self.read_u128("generated_transaction.sender_id")?,
            payer: self.read_u64("generated_transaction.payer")?,
            delay_until: self.read_i64("generated_transaction.delay_until")?,
            expiration: self.read_i64("generated_transaction.expiration")?,
            published: self.read_i64("generated_transaction.published")?,
            packed_trx: self.read_bytes("generated_transaction.packed_trx")?,
        })
    }

    /// Decodes one typed [`TableIdRow`] directly from the stream.
    pub fn read_table_id_row(&mut self) -> Result<TableIdRow, SnapshotError> {
        Ok(TableIdRow {
            code: self.read_u64("table_id.code")?,
            scope: self.read_u64("table_id.scope")?,
            table: self.read_u64("table_id.table")?,
            payer: self.read_u64("table_id.payer")?,
            count: self.read_u32("table_id.count")?,
        })
    }

    /// Decodes one typed [`CodeRow`] directly from the stream.
    pub fn read_code_row(&mut self) -> Result<CodeRow, SnapshotError> {
        Ok(CodeRow {
            code_hash: self.read_array::<32>("code_object.code_hash")?,
            code: self.read_bytes("code_object.code")?,
            code_ref_count: self.read_u64("code_object.code_ref_count")?,
            first_block_used: self.read_u32("code_object.first_block_used")?,
            vm_type: self.read_u8("code_object.vm_type")?,
            vm_version: self.read_u8("code_object.vm_version")?,
        })
    }

    /// Decodes one typed [`KeyValueRow`] inside a contract table chunk for `table_id`.
    pub fn read_key_value_row(&mut self, table_id: i64) -> Result<KeyValueRow, SnapshotError> {
        Ok(KeyValueRow {
            table_id,
            primary_key: self.read_u64("key_value.primary_key")?,
            payer: self.read_u64("key_value.payer")?,
            value: self.read_bytes("key_value.value")?,
        })
    }

    /// Decodes one typed [`Index64Row`] inside a contract table chunk for `table_id`.
    pub fn read_index64_row(&mut self, table_id: i64) -> Result<Index64Row, SnapshotError> {
        Ok(Index64Row {
            table_id,
            primary_key: self.read_u64("index64.primary_key")?,
            payer: self.read_u64("index64.payer")?,
            secondary_key: self.read_u64("index64.secondary_key")?,
        })
    }

    /// Decodes one typed [`Index128Row`] inside a contract table chunk for `table_id`.
    pub fn read_index128_row(&mut self, table_id: i64) -> Result<Index128Row, SnapshotError> {
        Ok(Index128Row {
            table_id,
            primary_key: self.read_u64("index128.primary_key")?,
            payer: self.read_u64("index128.payer")?,
            secondary_key: self.read_u128("index128.secondary_key")?,
        })
    }

    /// Decodes one typed [`Index256Row`] inside a contract table chunk for `table_id`.
    pub fn read_index256_row(&mut self, table_id: i64) -> Result<Index256Row, SnapshotError> {
        let primary_key = self.read_u64("index256.primary_key")?;
        let payer = self.read_u64("index256.payer")?;
        let lo = self.read_u128("index256.secondary_key[0]")?;
        let hi = self.read_u128("index256.secondary_key[1]")?;
        Ok(Index256Row {
            table_id,
            primary_key,
            payer,
            secondary_key: [lo, hi],
        })
    }

    /// Decodes one typed [`IndexDoubleRow`] inside a contract table chunk for `table_id`.
    pub fn read_index_double_row(
        &mut self,
        table_id: i64,
    ) -> Result<IndexDoubleRow, SnapshotError> {
        Ok(IndexDoubleRow {
            table_id,
            primary_key: self.read_u64("index_double.primary_key")?,
            payer: self.read_u64("index_double.payer")?,
            secondary_key_bits: self.read_u64("index_double.secondary_key")?,
        })
    }

    /// Decodes one typed [`IndexLongDoubleRow`] inside a contract table chunk for `table_id`.
    pub fn read_index_long_double_row(
        &mut self,
        table_id: i64,
    ) -> Result<IndexLongDoubleRow, SnapshotError> {
        Ok(IndexLongDoubleRow {
            table_id,
            primary_key: self.read_u64("index_long_double.primary_key")?,
            payer: self.read_u64("index_long_double.payer")?,
            secondary_key_bits: self.read_array::<16>("index_long_double.secondary_key")?,
        })
    }

    /// Decodes one lossless [`WirePublicKey`] directly from the stream (supporting core
    /// `K1`/`R1`/`WebAuthn` with arbitrary non-empty raw `rpid: Vec<u8>` bytes per Spring
    /// `elliptic_webauthn.hpp:55-64` & `elliptic_webauthn.cpp:276-278`, plus wallet `EM`/`ED`/`TR`).
    pub fn read_public_key(&mut self) -> Result<WirePublicKey, SnapshotError> {
        match self.read_varuint32("public_key.variant")? {
            0 => Ok(WirePublicKey::K1(self.read_array::<33>("public_key.k1")?)),
            1 => Ok(WirePublicKey::R1(self.read_array::<33>("public_key.r1")?)),
            2 => {
                let key_data = self.read_array::<33>("public_key.wa.point")?;
                let user_verification_type = self.read_u8("public_key.wa.user_presence")?;
                let rpid = self.read_bytes("public_key.wa.rpid")?;
                if rpid.is_empty() {
                    return Err(SnapshotError::MalformedSection {
                        section: self.section_name.to_owned(),
                        detail: "webauthn pubkey must have non empty rpid".to_owned(),
                    });
                }
                Ok(WirePublicKey::WebAuthn(WireWebAuthnPublicKey {
                    key_data,
                    user_verification_type,
                    rpid,
                }))
            }
            3 => Ok(WirePublicKey::Em(self.read_array::<33>("public_key.em")?)),
            4 => Ok(WirePublicKey::Ed(self.read_array::<32>("public_key.ed")?)),
            10 => Ok(WirePublicKey::Tr(self.read_array::<33>("public_key.tr")?)),
            other => Err(SnapshotError::MalformedSection {
                section: self.section_name.to_owned(),
                detail: format!("unknown public_key variant {other}"),
            }),
        }
    }

    /// Decodes one typed [`SnapshotAuthority`] directly from the stream without UTF-8
    /// `rpid` restrictions.
    pub fn read_authority(&mut self) -> Result<SnapshotAuthority, SnapshotError> {
        let threshold = self.read_u32("authority.threshold")?;
        let keys_len = self.read_varuint32("authority.keys.len")? as usize;
        let mut keys = Vec::with_capacity(keys_len.min(64));
        for _ in 0..keys_len {
            keys.push(SnapshotKeyWeight {
                key: self.read_public_key()?,
                weight: self.read_u16("key_weight.weight")?,
            });
        }
        let accounts_len = self.read_varuint32("authority.accounts.len")? as usize;
        let mut accounts = Vec::with_capacity(accounts_len.min(64));
        for _ in 0..accounts_len {
            accounts.push(PermissionLevelWeight {
                permission: PermissionLevel {
                    actor: self.read_u64("permission_level.actor")?,
                    permission: self.read_u64("permission_level.permission")?,
                },
                weight: self.read_u16("permission_level_weight.weight")?,
            });
        }
        let waits_len = self.read_varuint32("authority.waits.len")? as usize;
        let mut waits = Vec::with_capacity(waits_len.min(64));
        for _ in 0..waits_len {
            waits.push(WaitWeight {
                wait_sec: self.read_u32("wait_weight.wait_sec")?,
                weight: self.read_u16("wait_weight.weight")?,
            });
        }
        Ok(SnapshotAuthority {
            threshold,
            keys,
            accounts,
            waits,
        })
    }

    /// Decodes one `permission_object` row into exact `fc::raw` wire bytes while supporting
    /// both core (`K1`/`R1`/`WebAuthn`) and wallet fork (`EM` tag 3 / `ED` tag 4 / `TR` tag 10)
    /// public keys.
    pub fn read_permission_row_raw(&mut self) -> Result<Vec<u8>, SnapshotError> {
        let mut w = hyperion_snapshot::BinWriter::new();
        let hdr = self.read_array::<40>("permission.header")?;
        w.write_raw(&hdr);
        let threshold = self.read_u32("authority.threshold")?;
        w.write_u32(threshold);
        let keys_len = self.read_varuint32("authority.keys.len")?;
        w.write_varuint32(keys_len);
        for _ in 0..keys_len {
            let pk_kind = self.read_varuint32("public_key.variant")?;
            w.write_varuint32(pk_kind);
            match pk_kind {
                // 0 = K1 (33B), 1 = R1 (33B), 3 = EM (33B), 10 = TR (33B)
                0 | 1 | 3 | 10 => {
                    let pt = self.read_array::<33>("public_key.point")?;
                    w.write_raw(&pt);
                }
                2 => {
                    let pt = self.read_array::<33>("public_key.wa.point")?;
                    let up = self.read_u8("public_key.wa.user_presence")?;
                    let rpid = self.read_bytes("public_key.wa.rpid")?;
                    if rpid.is_empty() {
                        return Err(SnapshotError::MalformedSection {
                            section: self.section_name.to_owned(),
                            detail: "webauthn pubkey must have non empty rpid".to_owned(),
                        });
                    }
                    w.write_raw(&pt);
                    w.write_u8(up);
                    w.write_bytes(&rpid);
                }
                4 => {
                    let pt = self.read_array::<32>("public_key.ed")?;
                    w.write_raw(&pt);
                }
                other => {
                    return Err(SnapshotError::MalformedSection {
                        section: self.section_name.to_owned(),
                        detail: format!("unknown public_key variant {other}"),
                    });
                }
            }
            let weight = self.read_u16("key_weight.weight")?;
            w.write_u16(weight);
        }
        let accounts_len = self.read_varuint32("authority.accounts.len")?;
        w.write_varuint32(accounts_len);
        for _ in 0..accounts_len {
            let entry = self.read_array::<18>("permission_level_weight")?;
            w.write_raw(&entry);
        }
        let waits_len = self.read_varuint32("authority.waits.len")?;
        w.write_varuint32(waits_len);
        for _ in 0..waits_len {
            let entry = self.read_array::<6>("wait_weight")?;
            w.write_raw(&entry);
        }
        Ok(w.into_bytes())
    }

    /// Decodes one typed [`SnapshotPermissionRow`] (including inlined `last_used` and
    /// lossless [`SnapshotAuthority`] supporting non-UTF-8 WebAuthn `rpid` and `EM`/`ED`/`TR` keys).
    pub fn read_permission_row(&mut self) -> Result<SnapshotPermissionRow, SnapshotError> {
        Ok(SnapshotPermissionRow {
            parent: self.read_u64("permission.parent")?,
            owner: self.read_u64("permission.owner")?,
            name: self.read_u64("permission.name")?,
            last_updated: self.read_i64("permission.last_updated")?,
            last_used: self.read_i64("permission.last_used")?,
            auth: self.read_authority()?,
        })
    }

    /// Decodes one typed [`PermissionLinkRow`] directly from the stream.
    pub fn read_permission_link_row(&mut self) -> Result<PermissionLinkRow, SnapshotError> {
        Ok(PermissionLinkRow {
            account: self.read_u64("permission_link.account")?,
            code: self.read_u64("permission_link.code")?,
            message_type: self.read_u64("permission_link.message_type")?,
            required_permission: self.read_u64("permission_link.required_permission")?,
        })
    }

    /// Decodes one typed [`ResourceLimitsRow`] directly from the stream.
    pub fn read_resource_limits_row(&mut self) -> Result<ResourceLimitsRow, SnapshotError> {
        Ok(ResourceLimitsRow {
            owner: self.read_u64("resource_limits.owner")?,
            net_weight: self.read_i64("resource_limits.net_weight")?,
            cpu_weight: self.read_i64("resource_limits.cpu_weight")?,
            ram_bytes: self.read_i64("resource_limits.ram_bytes")?,
        })
    }

    fn read_usage_accumulator(&mut self) -> Result<UsageAccumulator, SnapshotError> {
        Ok(UsageAccumulator {
            last_ordinal: self.read_u32("usage_accumulator.last_ordinal")?,
            value_ex: self.read_u64("usage_accumulator.value_ex")?,
            consumed: self.read_u64("usage_accumulator.consumed")?,
        })
    }

    /// Decodes one typed [`ResourceUsageRow`] directly from the stream.
    pub fn read_resource_usage_row(&mut self) -> Result<ResourceUsageRow, SnapshotError> {
        Ok(ResourceUsageRow {
            owner: self.read_u64("resource_usage.owner")?,
            net_usage: self.read_usage_accumulator()?,
            cpu_usage: self.read_usage_accumulator()?,
            ram_usage: self.read_u64("resource_usage.ram_usage")?,
        })
    }
}

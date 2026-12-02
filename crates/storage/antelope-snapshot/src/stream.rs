//! True zero-section-buffer streaming reader for Spring v8 portable snapshots
//! (`.bin`, `.bin.gz`, `.bin.zst`, and in-memory byte buffers).
//!
//! Unlike whole-section readers that buffer an entire 750+ MiB `key_value_object`
//! payload into RAM, [`SectionStream`] reads directly from a buffered `io::Read`
//! with strict per-section byte bounds and reusable scratch buffers.

use std::fs::File;
use std::io::{self, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use hyperion_snapshot::types::ChainSnapshotHeader;
use hyperion_snapshot::{BinReader, FILE_FORMAT_VERSION, MAGIC, MAX_SIZE_OF_BYTE_ARRAYS};
use ruzstd::decoding::StreamingDecoder;
use sha2::{Digest, Sha256};

use crate::{SnapshotError, SnapshotSection, SnapshotVersion};

const IO_BUF_CAPACITY: usize = 256 * 1024;
const CHUNK_SCRATCH_LEN: usize = 64 * 1024;
const SINGLETON_MAX_BYTES: usize = MAX_SIZE_OF_BYTE_ARRAYS;

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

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

/// Forward-only framed reader over an uncompressed Spring v8 snapshot stream.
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
        let mut this = Self {
            reader: StreamReader::open(source, compute_raw_sha256)?,
            version: SnapshotVersion::V8,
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

        this.version = SnapshotVersion::from_u32(snap_hdr.version)?;
        Ok(this)
    }

    /// Validated snapshot schema version (`SnapshotVersion::V8`).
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
}

impl SectionStream<'_, '_> {
    /// Unread payload bytes remaining in this section.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.remaining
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
    /// enforcing Spring's `MAX_SIZE_OF_BYTE_ARRAYS` bound.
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
        buf.clear();
        buf.resize(len, 0);
        self.read_exact(buf, ctx)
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
                0 | 1 => {
                    let pt = self.read_array::<33>("public_key.point")?;
                    out.extend_from_slice(&pt);
                }
                2 => {
                    let pt = self.read_array::<33>("public_key.wa.point")?;
                    let up = self.read_u8("public_key.wa.user_presence")?;
                    self.read_bytes_into(tmp, "public_key.wa.rpid")?;
                    if std::str::from_utf8(tmp).is_err() {
                        return Err(SnapshotError::MalformedSection {
                            section: self.section_name.to_owned(),
                            detail: "invalid UTF-8 in WebAuthn rpid".to_owned(),
                        });
                    }
                    out.extend_from_slice(&pt);
                    out.push(up);
                    out.extend_from_slice(&(tmp.len() as u32).to_le_bytes());
                    out.extend_from_slice(tmp);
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

    /// Reads all remaining bytes in this section, capped at `max_len` (for singletons).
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
        let mut buf = vec![0u8; len];
        self.read_exact(&mut buf, "singleton payload")?;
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
}

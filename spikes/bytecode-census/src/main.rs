//! Phase 0 Spike 1: Deployed WASM Bytecode Census CLI.
//!
//! Streams deployed `code_object` entries from a Spring v8 portable snapshot
//! (`.bin`, `.gz`, `.zst`, `.tar.gz`, `.tar.zst`, or `-` for stdin streaming)
//! or standalone `.wasm` file(s) (`--wasm` / `--wasm-dir`) and emits a structured
//! JSON [`CensusReport`] covering:
//! - Execution-time parser relaxations & strict MVP vs. `mutable-global` validation (Q8)
//! - Floating-point opcode density across all 4 categories + 128-bit SoftFloat builtins (Q5)
//! - `memory.grow` static non-negative / static negative / dynamic operand analysis
//! - Observed `wasm_config` maximums and non-standard `env.*` host imports

mod analyzer;
mod intrinsics;
mod relaxations;

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, BufReader, Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use antelope_snapshot::{SnapshotSection as ExpectedSection, SnapshotVersion as ExpectedVersion};
use anyhow::{Context, Result, bail};
use clap::Parser;
use flate2::read::GzDecoder;
use hyperion_snapshot::types::{
    BlockStateDataV8, ChainSnapshotHeader, GlobalPropertyRow, ProtocolStateRow,
};
use hyperion_snapshot::{
    BinReader, FILE_FORMAT_VERSION, MAGIC, MAX_SIZE_OF_BYTE_ARRAYS, SnapshotSection,
    SnapshotVersion, WasmConfig,
};
use ruzstd::decoding::StreamingDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use analyzer::{
    CensusAccumulator, FloatContractRank, FloatOpcodeDensity, HostImportAudit, MemoryGrowSite,
    MemoryGrowStats, ModuleInput, NonStandardImportSample, ParserRelaxationCounts,
    ValidationFailureSample, WasmConfigObservedMax,
};
use intrinsics::is_spring_standard_intrinsic;

const IO_BUF_LEN: usize = 256 * 1024;
const SKIP_BUF_LEN: usize = 64 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

/// Phase 0 Spike 1: Audit deployed Antelope WASM contracts from a Spring v8 portable snapshot.
#[derive(Debug, Parser)]
#[command(
    name = "bytecode-census",
    about = "Phase 0 Spike 1: Antelope WASM bytecode census"
)]
pub struct Cli {
    /// Path to a Spring v8 portable snapshot (`.bin`, `.gz`, `.zst`, `.tar.gz`, `.tar.zst`, or `-` for stdin).
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Optional display label recorded in `snapshot_metadata.filename` when streaming from stdin (`--snapshot -`).
    #[arg(long, value_name = "LABEL")]
    pub source_label: Option<String>,

    /// Path to a single standalone `.wasm` module to analyze.
    #[arg(long, value_name = "WASM_PATH")]
    pub wasm: Option<PathBuf>,

    /// Path to a directory of standalone `.wasm` files to analyze.
    #[arg(long, value_name = "DIR_PATH")]
    pub wasm_dir: Option<PathBuf>,

    /// Optional output path for the JSON census report (defaults to stdout).
    #[arg(long, value_name = "JSON_PATH")]
    pub output: Option<PathBuf>,

    /// Stop streaming the snapshot immediately after finishing `eosio::chain::code_object`.
    #[arg(long)]
    pub stop_after_code: bool,

    /// Emit an empty scaffold schema JSON without reading any input file.
    #[arg(long)]
    pub print_schema: bool,
}

/// Metadata extracted from a scanned Spring v8 portable snapshot.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMetadata {
    /// Base filename of the snapshot (no directory path).
    pub filename: String,
    /// Compressed or raw file size in bytes (or compressed bytes read when streaming stdin).
    pub file_bytes: u64,
    /// Lowercase hex SHA-256 of the input snapshot file (or streamed prefix when reading stdin).
    pub file_sha256: String,
    /// Verified snapshot header version (`8` for Spring v8).
    pub snapshot_version: u32,
    /// Head block number decoded from `eosio::chain::block_state`, if present.
    pub block_num: Option<u32>,
    /// Consensus mode decoded from `eosio::chain::block_state` (`savanna`, `legacy`, `transition`).
    pub consensus_mode: Option<String>,
    /// Hex-encoded chain ID decoded from `eosio::chain::global_property_object`, if present.
    pub chain_id: Option<String>,
    /// Active on-chain `wasm_config` decoded from `eosio::chain::global_property_object`, if present.
    pub onchain_wasm_config: Option<WasmConfig>,
    /// Number of whitelisted intrinsics recorded in `protocol_state_object`.
    pub onchain_whitelisted_intrinsics_count: Option<u64>,
    /// Any on-chain whitelisted intrinsics outside Spring's 197 standard `env.*` list.
    pub onchain_non_standard_whitelisted_intrinsics: Vec<String>,
    /// Non-fatal section decoding warnings (e.g., chain-specific fork layout diffs in non-code sections).
    pub warnings: Vec<String>,
    /// Section inventory observed while streaming (`name`, `rows`, `payload_len`).
    pub sections_seen: Vec<SectionInventoryRow>,
}

/// Summary of a single section encountered in a snapshot stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionInventoryRow {
    /// Raw section name from snapshot frame.
    pub name: String,
    /// Whether `hyperion-snapshot` recognized it as one of the 25 standard Spring v8 sections.
    pub recognized: bool,
    /// Declared row count.
    pub rows: u64,
    /// Raw payload size in bytes.
    pub payload_len: u64,
}

/// Top-level JSON report produced by Spike 1 (`bytecode-census`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CensusReport {
    /// Schema format version.
    pub schema_version: u32,
    /// Required Spring snapshot format version (`8`; v7 is rejected).
    pub expected_snapshot_version: u32,
    /// Snapshot section scanned (`eosio::chain::code_object`).
    pub target_section: String,
    /// Snapshot metadata (populated in `--snapshot` mode).
    pub snapshot_metadata: Option<SnapshotMetadata>,
    /// Total `code_object` rows (or `.wasm` files) inspected.
    pub total_contracts: u64,
    /// Unique `code_hash` modules inspected.
    pub unique_code_hashes: u64,
    /// Sum of `code_ref_count` across all scanned `code_object` rows.
    pub total_code_ref_count: u64,
    /// Histogram of `(vm_type,vm_version)` across scanned contracts.
    pub vm_type_version_histogram: BTreeMap<String, u64>,
    /// Number of modules that failed `wasmparser` body parsing even after relaxation normalization.
    pub parse_errors: u64,
    /// Counts of the 3 execution-time parser relaxations (+ legacy trailing-code audit & MVP check).
    pub parser_relaxations: ParserRelaxationCounts,
    /// Contracts exporting at least one mutable global (`forbid_export_mutable_globals = false`).
    pub exported_mutable_globals: u64,
    /// Up to 20 sample contracts exporting mutable globals.
    pub exported_mutable_global_samples: Vec<String>,
    /// Aggregate float opcode density statistics & top-15 rankings.
    pub float_opcode_density: FloatOpcodeDensity,
    /// `memory.grow` static/dynamic/negative breakdown & context samples.
    pub memory_grow: MemoryGrowStats,
    /// Maximum observed metrics across deployed contracts compared against `wasm_config`.
    pub wasm_config_observed_max: WasmConfigObservedMax,
    /// Host function import audit against Spring's 197 standard `env.*` intrinsics.
    pub host_imports: HostImportAudit,
    /// Wall-clock scan duration in milliseconds.
    pub elapsed_ms: u64,
    /// Completion status label.
    pub status: String,
}

impl CensusReport {
    /// Constructs an empty schema report.
    #[must_use]
    pub fn scaffold_empty() -> Self {
        Self {
            schema_version: 2,
            expected_snapshot_version: ExpectedVersion::V8.as_u32(),
            target_section: ExpectedSection::Code.section_name().to_owned(),
            snapshot_metadata: None,
            total_contracts: 0,
            unique_code_hashes: 0,
            total_code_ref_count: 0,
            vm_type_version_histogram: BTreeMap::new(),
            parse_errors: 0,
            parser_relaxations: ParserRelaxationCounts::default(),
            exported_mutable_globals: 0,
            exported_mutable_global_samples: Vec::new(),
            float_opcode_density: FloatOpcodeDensity::default(),
            memory_grow: MemoryGrowStats::default(),
            wasm_config_observed_max: WasmConfigObservedMax::default(),
            host_imports: HostImportAudit::default(),
            elapsed_ms: 0,
            status: "empty_schema".to_owned(),
        }
    }

    fn from_accumulator(
        mut acc: CensusAccumulator,
        snapshot_metadata: Option<SnapshotMetadata>,
        elapsed_ms: u64,
        status: &str,
    ) -> Self {
        acc.finalize();
        Self {
            schema_version: 2,
            expected_snapshot_version: ExpectedVersion::V8.as_u32(),
            target_section: ExpectedSection::Code.section_name().to_owned(),
            snapshot_metadata,
            total_contracts: acc.total_contracts,
            unique_code_hashes: acc.unique_code_hashes.len() as u64,
            total_code_ref_count: acc.total_code_ref_count,
            vm_type_version_histogram: acc.vm_type_version_histogram,
            parse_errors: acc.parse_errors,
            parser_relaxations: acc.parser_relaxations,
            exported_mutable_globals: acc.exported_mutable_globals,
            exported_mutable_global_samples: acc.exported_mutable_global_samples,
            float_opcode_density: acc.float_opcode_density,
            memory_grow: acc.memory_grow,
            wasm_config_observed_max: acc.wasm_config_observed_max,
            host_imports: acc.host_imports,
            elapsed_ms,
            status: status.to_owned(),
        }
    }
}

/// Decodes an Antelope 64-bit base32 account name into its canonical ASCII representation.
fn decode_antelope_name(raw: u64) -> String {
    const CHARMAP: &[u8; 32] = b".12345abcdefghijklmnopqrstuvwxyz";
    let mut chars = [b'.'; 13];
    let mut tmp = raw;
    for i in 0..=12 {
        let idx = if i == 0 {
            (tmp & 0x0f) as usize
        } else {
            (tmp & 0x1f) as usize
        };
        chars[12 - i] = CHARMAP[idx];
        tmp >>= if i == 0 { 4 } else { 5 };
    }
    let mut end = 13;
    while end > 0 && chars[end - 1] == b'.' {
        end -= 1;
    }
    String::from_utf8_lossy(&chars[..end]).into_owned()
}

fn hash_file_sha256(path: &Path) -> Result<(u64, String)> {
    let file = File::open(path)
        .with_context(|| format!("failed to open file for SHA-256: {}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("failed reading file for SHA-256: {}", path.display()))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Transparently tracks compressed bytes and SHA-256 while streaming stdin.
struct StreamMeter {
    bytes: u64,
    hasher: Sha256,
}

struct MeteredReader<R> {
    inner: R,
    meter: Arc<Mutex<StreamMeter>>,
}

impl<R: Read> Read for MeteredReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0
            && let Ok(mut m) = self.meter.lock()
        {
            m.bytes += n as u64;
            m.hasher.update(&buf[..n]);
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

fn parse_tar_octal(field: &[u8]) -> Result<u64> {
    let trimmed = field
        .iter()
        .copied()
        .take_while(|&b| b != 0 && b != b' ')
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(&trimmed).context("non-UTF-8 tar octal size")?;
    u64::from_str_radix(s.trim(), 8).with_context(|| format!("invalid tar octal size '{s}'"))
}

/// Auto-detects compression (`.bin`, `.gz`, `.zst`) and transparently unwraps a
/// POSIX `ustar` tar archive (`.tar.gz`, `.tgz`, `.tar.zst`) to its inner `snapshot*.bin`
/// stream without writing any unpacked file to disk.
fn open_decompressed_snapshot_reader<'a, R: Read + 'a>(mut raw: R) -> Result<Box<dyn Read + 'a>> {
    let mut magic = [0u8; 4];
    let n = read_prefix(&mut raw, &mut magic).context("failed peeking snapshot magic bytes")?;
    let chained = Cursor::new(magic[..n].to_vec()).chain(raw);
    let buffered = BufReader::with_capacity(IO_BUF_LEN, chained);

    let mut decomp: Box<dyn Read + 'a> = if n >= 4 && magic[..4] == ZSTD_MAGIC {
        let dec = StreamingDecoder::new(buffered)
            .map_err(|e| anyhow::anyhow!("zstd decoder init failed: {e}"))?;
        Box::new(BufReader::with_capacity(IO_BUF_LEN, dec))
    } else if n >= 2 && magic[..2] == GZIP_MAGIC {
        Box::new(BufReader::with_capacity(
            IO_BUF_LEN,
            GzDecoder::new(buffered),
        ))
    } else {
        Box::new(buffered)
    };

    // Sniff decompressed stream: raw Antelope snapshot magic vs. POSIX tar archive.
    let mut inner_magic = [0u8; 4];
    let m = read_prefix(&mut decomp, &mut inner_magic)
        .context("failed peeking decompressed snapshot magic")?;
    if m == 4 && u32::from_le_bytes(inner_magic) == MAGIC {
        return Ok(Box::new(Cursor::new(inner_magic.to_vec()).chain(decomp)));
    }

    // Check if the decompressed payload is a POSIX `ustar` tar archive wrapping a `.bin`.
    let mut hdr = [0u8; 512];
    hdr[..m].copy_from_slice(&inner_magic[..m]);
    let rest =
        read_prefix(&mut decomp, &mut hdr[m..]).context("failed reading candidate tar header")?;
    if m + rest < 512 || &hdr[257..262] != b"ustar" {
        return Ok(Box::new(
            Cursor::new(hdr[..m + rest].to_vec()).chain(decomp),
        ));
    }

    // Walk tar headers until we reach the first regular file entry (typeflag '0' or '\0').
    let mut current_hdr = hdr;
    loop {
        if current_hdr.iter().all(|&b| b == 0) {
            bail!("tar archive ended before finding an inner snapshot .bin file");
        }
        let size = parse_tar_octal(&current_hdr[124..136])?;
        let typeflag = current_hdr[156];
        if typeflag == b'0' || typeflag == 0 {
            return Ok(Box::new(decomp.take(size)));
        }
        // Skip non-regular entries (directories, PAX 'x'/'g', GNU longname 'L') padded to 512B.
        let padded = size.div_ceil(512) * 512;
        let mut to_skip = padded;
        let mut scratch = [0u8; SKIP_BUF_LEN];
        while to_skip > 0 {
            let chunk = usize::try_from(to_skip.min(SKIP_BUF_LEN as u64)).unwrap_or(SKIP_BUF_LEN);
            decomp
                .read_exact(&mut scratch[..chunk])
                .context("failed skipping tar metadata entry")?;
            to_skip -= chunk as u64;
        }
        decomp
            .read_exact(&mut current_hdr)
            .context("failed reading next tar header")?;
    }
}

struct StreamingSectionHeader {
    name: String,
    kind: Option<SnapshotSection>,
    rows: u64,
    payload_len: u64,
}

/// Zero-section-buffer row-streaming Spring v8 snapshot reader so multi-million-account
/// mainnet snapshots (`account_metadata_object`, `code_object`) scan in bounded RAM.
struct StreamingV8Reader<'a> {
    reader: Box<dyn Read + 'a>,
    eof: bool,
    skip_buf: Vec<u8>,
}

impl<'a> StreamingV8Reader<'a> {
    fn open(reader: Box<dyn Read + 'a>, filename: &str) -> Result<Self> {
        let mut this = Self {
            reader,
            eof: false,
            skip_buf: vec![0u8; SKIP_BUF_LEN],
        };

        let magic = this.read_u32_exact("snapshot magic")?;
        if magic != MAGIC {
            bail!("invalid snapshot magic 0x{magic:08x} in '{filename}' (expected 0x{MAGIC:08x})");
        }
        let file_fmt = this.read_u32_exact("file format version")?;
        if file_fmt != FILE_FORMAT_VERSION {
            bail!(
                "unsupported snapshot file format version {file_fmt} in '{filename}' (expected {FILE_FORMAT_VERSION})"
            );
        }

        let header = this
            .next_section()?
            .ok_or_else(|| anyhow::anyhow!("missing chain_snapshot_header in '{filename}'"))?;
        if header.kind != Some(SnapshotSection::ChainSnapshotHeader) {
            bail!(
                "expected first section chain_snapshot_header in '{filename}', found '{}'",
                header.name
            );
        }
        let payload = this.read_bounded_bytes(header.payload_len, 64, &header.name)?;
        let mut br = BinReader::new(&payload);
        let snap_hdr = ChainSnapshotHeader::decode(&mut br)
            .map_err(|e| anyhow::anyhow!("failed decoding chain_snapshot_header: {e}"))?;
        if let Err(err) = SnapshotVersion::from_u32(snap_hdr.version) {
            bail!(
                "snapshot '{filename}' has unsupported snapshot header version {} ({err}); Spring v8 is required",
                snap_hdr.version
            );
        }
        Ok(this)
    }

    fn next_section(&mut self) -> Result<Option<StreamingSectionHeader>> {
        if self.eof {
            return Ok(None);
        }
        let size = self.read_u64_exact("section size")?;
        if size == u64::MAX {
            self.eof = true;
            return Ok(None);
        }
        if size < 8 {
            bail!("malformed snapshot section size {size} < 8");
        }
        let rows = self.read_u64_exact("section rows")?;
        let name = self.read_cstr(size - 8)?;
        let header_bytes = 8u64 + name.len() as u64 + 1;
        if size < header_bytes {
            bail!("section '{name}' size {size} < header {header_bytes}");
        }
        let payload_len = size - header_bytes;
        let kind = SnapshotSection::from_section_name(&name);
        Ok(Some(StreamingSectionHeader {
            name,
            kind,
            rows,
            payload_len,
        }))
    }

    fn skip_bytes(&mut self, mut len: u64, ctx: &str) -> Result<()> {
        while len > 0 {
            let chunk =
                usize::try_from(len.min(self.skip_buf.len() as u64)).unwrap_or(SKIP_BUF_LEN);
            self.reader
                .read_exact(&mut self.skip_buf[..chunk])
                .with_context(|| format!("failed skipping {ctx}"))?;
            len -= chunk as u64;
        }
        Ok(())
    }

    fn read_bounded_bytes(&mut self, len: u64, max: usize, ctx: &str) -> Result<Vec<u8>> {
        let len_usize = usize::try_from(len)
            .with_context(|| format!("section '{ctx}' length {len} overflows usize"))?;
        if len_usize > max {
            bail!("section '{ctx}' length {len_usize} exceeds bound {max}");
        }
        let mut buf = vec![0u8; len_usize];
        self.reader
            .read_exact(&mut buf)
            .with_context(|| format!("failed reading section '{ctx}'"))?;
        Ok(buf)
    }

    fn read_u8_exact(&mut self, ctx: &str) -> Result<u8> {
        let mut b = [0u8; 1];
        self.reader
            .read_exact(&mut b)
            .with_context(|| format!("failed reading {ctx}"))?;
        Ok(b[0])
    }

    fn read_u32_exact(&mut self, ctx: &str) -> Result<u32> {
        let mut b = [0u8; 4];
        self.reader
            .read_exact(&mut b)
            .with_context(|| format!("failed reading {ctx}"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64_exact(&mut self, ctx: &str) -> Result<u64> {
        let mut b = [0u8; 8];
        self.reader
            .read_exact(&mut b)
            .with_context(|| format!("failed reading {ctx}"))?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_array<const N: usize>(&mut self, ctx: &str) -> Result<[u8; N]> {
        let mut b = [0u8; N];
        self.reader
            .read_exact(&mut b)
            .with_context(|| format!("failed reading {ctx}"))?;
        Ok(b)
    }

    fn read_varuint32(&mut self, ctx: &str) -> Result<(u32, u64)> {
        let mut value = 0u64;
        let mut shift = 0u32;
        let mut consumed = 0u64;
        loop {
            let byte = self.read_u8_exact(ctx)?;
            consumed += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                let v = u32::try_from(value)
                    .map_err(|_| anyhow::anyhow!("varuint32 overflow in {ctx}"))?;
                return Ok((v, consumed));
            }
            shift += 7;
            if shift >= 35 {
                bail!("varuint32 exceeded 5 bytes in {ctx}");
            }
        }
    }

    fn read_cstr(&mut self, max_bytes: u64) -> Result<String> {
        let mut bytes = Vec::with_capacity(64);
        let mut read = 0u64;
        loop {
            if read >= max_bytes {
                bail!("unterminated section name exceeded section size");
            }
            let b = self.read_u8_exact("section name")?;
            read += 1;
            if b == 0 {
                break;
            }
            bytes.push(b);
        }
        String::from_utf8(bytes).context("section name is not valid UTF-8")
    }
}

/// Scans a Spring v8 portable snapshot from any `Read` stream (`.bin`, `.gz`, `.zst`, `.tar.gz`, `.tar.zst`).
fn scan_snapshot_reader<'a, R: Read + 'a>(
    raw_reader: R,
    filename: String,
    initial_file_bytes: Option<(u64, String)>,
    stop_after_code: bool,
) -> Result<CensusReport> {
    let started = Instant::now();
    let meter = Arc::new(Mutex::new(StreamMeter {
        bytes: 0,
        hasher: Sha256::new(),
    }));
    let metered = MeteredReader {
        inner: raw_reader,
        meter: Arc::clone(&meter),
    };
    let decomp = open_decompressed_snapshot_reader(metered)?;
    let mut stream = StreamingV8Reader::open(decomp, &filename)?;

    let mut meta = SnapshotMetadata {
        filename: filename.clone(),
        file_bytes: initial_file_bytes.as_ref().map_or(0, |(b, _)| *b),
        file_sha256: initial_file_bytes
            .as_ref()
            .map_or_else(String::new, |(_, h)| h.clone()),
        snapshot_version: ExpectedVersion::V8.as_u32(),
        ..SnapshotMetadata::default()
    };

    let mut code_accounts: HashMap<([u8; 32], u8, u8), Vec<String>> = HashMap::new();
    let mut acc = CensusAccumulator::default();
    let mut wasm_scratch: Vec<u8> = Vec::with_capacity(256 * 1024);

    while let Some(header) = stream
        .next_section()
        .context("failed reading next snapshot section header")?
    {
        meta.sections_seen.push(SectionInventoryRow {
            name: header.name.clone(),
            recognized: header.kind.is_some(),
            rows: header.rows,
            payload_len: header.payload_len,
        });

        match header.kind {
            Some(SnapshotSection::BlockState) => {
                let raw = stream.read_bounded_bytes(
                    header.payload_len,
                    MAX_SIZE_OF_BYTE_ARRAYS,
                    &header.name,
                )?;
                let mut br = BinReader::new(&raw);
                match BlockStateDataV8::decode(&mut br) {
                    Ok(bs) => {
                        meta.block_num = bs.block_num();
                        meta.consensus_mode = Some(match (&bs.savanna, &bs.legacy) {
                            (Some(_), Some(_)) => "transition".to_owned(),
                            (Some(_), None) => "savanna".to_owned(),
                            (None, Some(_)) => "legacy".to_owned(),
                            (None, None) => "empty".to_owned(),
                        });
                        if !br.is_empty() {
                            meta.warnings.push(format!(
                                "block_state had {} trailing fork bytes (non-fatal)",
                                br.remaining()
                            ));
                        }
                    }
                    Err(err) => {
                        meta.warnings
                            .push(format!("block_state decode warning (non-fatal): {err}"));
                    }
                }
            }
            Some(SnapshotSection::AccountMetadata) => {
                // Stream fixed 86-byte rows without buffering hundreds of MiB into RAM!
                let expected = header.rows.saturating_mul(86);
                if expected <= header.payload_len {
                    for _ in 0..header.rows {
                        let row = stream.read_array::<86>("account_metadata")?;
                        let code_hash: [u8; 32] = row[40..72].try_into().expect("32 bytes");
                        if code_hash != [0u8; 32] {
                            let name_raw = u64::from_le_bytes(row[0..8].try_into().expect("8B"));
                            let vm_type = row[84];
                            let vm_version = row[85];
                            let acct = decode_antelope_name(name_raw);
                            let entry = code_accounts
                                .entry((code_hash, vm_type, vm_version))
                                .or_default();
                            if entry.len() < 10 {
                                entry.push(acct);
                            }
                        }
                    }
                    let rem = header.payload_len - expected;
                    if rem > 0 {
                        meta.warnings.push(format!(
                            "account_metadata_object had {rem} trailing bytes (non-fatal)"
                        ));
                        stream.skip_bytes(rem, "account_metadata trailing")?;
                    }
                } else {
                    meta.warnings.push(format!(
                        "account_metadata_object size {} < {}*86 (skipped)",
                        header.payload_len, header.rows
                    ));
                    stream.skip_bytes(header.payload_len, &header.name)?;
                }
            }
            Some(SnapshotSection::GlobalProperty) => {
                let raw = stream.read_bounded_bytes(
                    header.payload_len,
                    MAX_SIZE_OF_BYTE_ARRAYS,
                    &header.name,
                )?;
                let mut br = BinReader::new(&raw);
                match GlobalPropertyRow::decode(&mut br) {
                    Ok(gp) => {
                        meta.chain_id = Some(hex::encode(gp.chain_id));
                        meta.onchain_wasm_config = Some(gp.wasm_configuration);
                        if !br.is_empty() {
                            meta.warnings.push(format!(
                                "global_property_object had {} trailing fork bytes (non-fatal)",
                                br.remaining()
                            ));
                        }
                    }
                    Err(err) => {
                        meta.warnings.push(format!(
                            "global_property_object decode warning (non-fatal): {err}"
                        ));
                    }
                }
            }
            Some(SnapshotSection::ProtocolState) => {
                let raw = stream.read_bounded_bytes(
                    header.payload_len,
                    MAX_SIZE_OF_BYTE_ARRAYS,
                    &header.name,
                )?;
                let mut br = BinReader::new(&raw);
                match ProtocolStateRow::decode(&mut br) {
                    Ok(ps) => {
                        meta.onchain_whitelisted_intrinsics_count =
                            Some(ps.whitelisted_intrinsics.len() as u64);
                        let mut non_std: Vec<String> = ps
                            .whitelisted_intrinsics
                            .into_iter()
                            .filter(|name| !is_spring_standard_intrinsic("env", name))
                            .collect();
                        non_std.sort();
                        meta.onchain_non_standard_whitelisted_intrinsics = non_std;
                        if !br.is_empty() {
                            meta.warnings.push(format!(
                                "protocol_state_object had {} trailing fork bytes (non-fatal)",
                                br.remaining()
                            ));
                        }
                    }
                    Err(err) => {
                        meta.warnings.push(format!(
                            "protocol_state_object decode warning (non-fatal): {err}"
                        ));
                    }
                }
            }
            Some(SnapshotSection::Code) => {
                // Stream code_object rows one by one (reusing wasm_scratch) so multi-thousand-contract
                // mainnet snapshots never buffer a 1+ GiB Vec<CodeRow> in memory!
                let mut consumed = 0u64;
                for idx in 0..header.rows {
                    let code_hash = stream.read_array::<32>("code_object.code_hash")?;
                    consumed += 32;
                    let (code_len_u32, vu_len) = stream.read_varuint32("code_object.code.len")?;
                    consumed += vu_len;
                    let code_len = code_len_u32 as usize;
                    if code_len > MAX_SIZE_OF_BYTE_ARRAYS {
                        bail!(
                            "code_object[{idx}] code length {code_len} exceeds MAX_SIZE_OF_BYTE_ARRAYS"
                        );
                    }
                    wasm_scratch.clear();
                    wasm_scratch.resize(code_len, 0);
                    stream
                        .reader
                        .read_exact(&mut wasm_scratch)
                        .with_context(|| format!("failed reading code_object[{idx}] wasm bytes"))?;
                    consumed += code_len as u64;

                    let code_ref_count = stream.read_u64_exact("code_object.code_ref_count")?;
                    let first_block_used = stream.read_u32_exact("code_object.first_block_used")?;
                    let vm_type = stream.read_u8_exact("code_object.vm_type")?;
                    let vm_version = stream.read_u8_exact("code_object.vm_version")?;
                    consumed += 14;

                    let accounts = code_accounts
                        .get(&(code_hash, vm_type, vm_version))
                        .cloned()
                        .unwrap_or_default();
                    acc.analyze_module(&ModuleInput {
                        code_hash: hex::encode(code_hash),
                        accounts,
                        code_ref_count,
                        first_block_used,
                        vm_type,
                        vm_version,
                        wasm: &wasm_scratch,
                    });
                }
                if consumed < header.payload_len {
                    let rem = header.payload_len - consumed;
                    meta.warnings.push(format!(
                        "code_object had {rem} trailing bytes after {} rows",
                        header.rows
                    ));
                    stream.skip_bytes(rem, "code_object trailing")?;
                }
                if stop_after_code {
                    break;
                }
            }
            _ => {
                stream
                    .skip_bytes(header.payload_len, &header.name)
                    .with_context(|| format!("failed skipping section '{}'", header.name))?;
            }
        }
    }

    if initial_file_bytes.is_none()
        && let Ok(m) = meter.lock()
    {
        meta.file_bytes = m.bytes;
        meta.file_sha256 = hex::encode(m.hasher.clone().finalize());
    }

    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(CensusReport::from_accumulator(
        acc,
        Some(meta),
        elapsed_ms,
        if stop_after_code {
            "completed_stop_after_code"
        } else {
            "completed"
        },
    ))
}

/// Scans a Spring v8 portable snapshot file (`.bin`, `.gz`, `.zst`, `.tar.gz`, `.tar.zst`).
pub fn scan_snapshot(path: &Path, stop_after_code: bool) -> Result<CensusReport> {
    let (file_bytes, file_sha256) = hash_file_sha256(path)?;
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("snapshot")
        .to_owned();
    let file = File::open(path)
        .with_context(|| format!("failed to open snapshot '{}'", path.display()))?;
    scan_snapshot_reader(
        file,
        filename,
        Some((file_bytes, file_sha256)),
        stop_after_code,
    )
}

/// Scans one or more standalone `.wasm` files from disk (used for targeted tests and local corpora).
pub fn scan_wasm_files(paths: &[PathBuf]) -> Result<CensusReport> {
    let started = Instant::now();
    let mut acc = CensusAccumulator::default();
    for path in paths {
        let wasm = fs::read(path)
            .with_context(|| format!("failed to read wasm file {}", path.display()))?;
        let digest = Sha256::digest(&wasm);
        let label = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("module")
            .to_owned();
        acc.analyze_module(&ModuleInput {
            code_hash: hex::encode(digest),
            accounts: vec![label],
            code_ref_count: 1,
            first_block_used: 0,
            vm_type: 0,
            vm_version: 0,
            wasm: &wasm,
        });
    }
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(CensusReport::from_accumulator(
        acc,
        None,
        elapsed_ms,
        "completed_wasm_files",
    ))
}

fn collect_wasm_dir(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("failed to read wasm directory {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("wasm") {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

fn emit_report(report: &CensusReport, output: Option<&PathBuf>) -> Result<()> {
    let json = serde_json::to_string_pretty(report).context("failed to serialize CensusReport")?;
    if let Some(path) = output {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).with_context(|| {
                format!("failed to create output directory {}", parent.display())
            })?;
        }
        fs::write(path, &json)
            .with_context(|| format!("failed to write census report to {}", path.display()))?;
    } else {
        println!("{json}");
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.print_schema {
        let report = CensusReport::scaffold_empty();
        return emit_report(&report, cli.output.as_ref());
    }

    if let Some(snapshot_path) = cli.snapshot {
        let report = if snapshot_path.as_os_str() == "-" {
            let label = cli
                .source_label
                .unwrap_or_else(|| "stdin-snapshot".to_owned());
            let stdin = io::stdin();
            let lock = stdin.lock();
            scan_snapshot_reader(lock, label, None, cli.stop_after_code)?
        } else {
            if !snapshot_path.exists() {
                bail!("snapshot file does not exist: {}", snapshot_path.display());
            }
            scan_snapshot(&snapshot_path, cli.stop_after_code)?
        };
        return emit_report(&report, cli.output.as_ref());
    }

    if let Some(wasm_path) = cli.wasm {
        if !wasm_path.exists() {
            bail!("wasm file does not exist: {}", wasm_path.display());
        }
        let report = scan_wasm_files(&[wasm_path])?;
        return emit_report(&report, cli.output.as_ref());
    }

    if let Some(wasm_dir) = cli.wasm_dir {
        if !wasm_dir.is_dir() {
            bail!("wasm directory does not exist: {}", wasm_dir.display());
        }
        let files = collect_wasm_dir(&wasm_dir)?;
        let report = scan_wasm_files(&files)?;
        return emit_report(&report, cli.output.as_ref());
    }

    bail!(
        "missing input: supply --snapshot <PATH|->, --wasm <WASM_PATH>, --wasm-dir <DIR>, or --print-schema"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use hyperion_snapshot::{
        AccountMetadataRow, CodeRow, GlobalPropertyRow, ProtocolStateRow, SectionData,
        SnapshotBuilder,
    };
    use std::io::Write;

    #[test]
    fn cli_parses_snapshot_and_output_flags() {
        let cli = Cli::try_parse_from([
            "bytecode-census",
            "--snapshot",
            "sample.bin",
            "--output",
            "report.json",
        ])
        .expect("CLI flags should parse");
        assert_eq!(cli.snapshot, Some(PathBuf::from("sample.bin")));
        assert_eq!(cli.output, Some(PathBuf::from("report.json")));
        assert!(!cli.print_schema);
    }

    #[test]
    fn antelope_name_decoding_matches_canonical_values() {
        // "eosio.token" encoded in Antelope base32: 0x5530ea033482a600
        assert_eq!(decode_antelope_name(0x5530_ea03_3482_a600), "eosio.token");
        // "eosio" = 0x5530ea0000000000
        assert_eq!(decode_antelope_name(0x5530_ea00_0000_0000), "eosio");
        assert_eq!(decode_antelope_name(0), "");
    }

    #[test]
    fn census_report_json_round_trip() {
        let mut report = CensusReport::scaffold_empty();
        report.total_contracts = 1_250;
        report.unique_code_hashes = 900;
        report.parser_relaxations.allow_u32_limit_flags = 4;
        report.exported_mutable_globals = 17;
        report.memory_grow.static_negative_sites = 1;
        report.memory_grow.dynamic_delta_sites = 42;

        let json = serde_json::to_string(&report).expect("serialize");
        let parsed: CensusReport = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, report);
        assert_eq!(parsed.expected_snapshot_version, 8);
        assert_eq!(parsed.target_section, "eosio::chain::code_object");
    }

    fn build_posix_tar_entry(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        let size_octal = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(size_octal.as_bytes());
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        hdr[148..156].copy_from_slice(b"        ");
        let csum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let csum_octal = format!("{csum:06o}\0 ");
        hdr[148..156].copy_from_slice(csum_octal.as_bytes());

        let mut tar = Vec::with_capacity(512 + payload.len() + 1024);
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        tar.resize(tar.len() + pad, 0);
        tar.resize(tar.len() + 1024, 0); // EOF blocks
        tar
    }

    #[test]
    fn scans_synthetic_v8_snapshot_raw_zst_and_targz_and_rejects_v7() {
        // Spring's verbatim `varuint_memory_flags` WASM fixture
        let relax_wasm: Vec<u8> = vec![
            0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x01, 0x60, 0x03, 0x7e,
            0x7e, 0x7e, 0x00, 0x03, 0x02, 0x01, 0x00, 0x04, 0x08, 0x01, 0x70, 0x80, 0x02, 0x80,
            0x80, 0x80, 0x00, 0x07, 0x09, 0x01, 0x05, b'a', b'p', b'p', b'l', b'y', 0x00, 0x00,
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
        ];
        let hash: [u8; 32] = Sha256::digest(&relax_wasm).into();

        let mut builder = SnapshotBuilder::v8();
        builder.push_section(&SectionData::AccountMetadata(vec![AccountMetadataRow {
            name: 0x5530_ea03_3482_a600, // eosio.token
            recv_sequence: 1,
            auth_sequence: 1,
            code_sequence: 1,
            abi_sequence: 1,
            code_hash: hash,
            last_code_update: 0,
            flags: 0,
            vm_type: 0,
            vm_version: 0,
        }]));
        builder.push_section(&SectionData::GlobalProperty(GlobalPropertyRow {
            chain_id: [0x11; 32],
            wasm_configuration: WasmConfig {
                max_pages: 528,
                max_call_depth: 251,
                ..WasmConfig::default()
            },
            ..GlobalPropertyRow::default()
        }));
        builder.push_section(&SectionData::ProtocolState(ProtocolStateRow {
            whitelisted_intrinsics: vec!["require_auth".to_owned(), "custom_op".to_owned()],
            ..ProtocolStateRow::default()
        }));
        builder.push_section(&SectionData::Code(vec![CodeRow {
            code_hash: hash,
            code: relax_wasm,
            code_ref_count: 2,
            first_block_used: 123,
            vm_type: 0,
            vm_version: 0,
        }]));
        let bytes = builder.finish();

        // 1. Raw .bin file
        let tmp = std::env::temp_dir().join("bytecode_census_synthetic_v8.bin");
        fs::write(&tmp, &bytes).expect("write v8 snapshot");
        let report = scan_snapshot(&tmp, false).expect("scan v8 snapshot");
        let _ = fs::remove_file(&tmp);

        assert_eq!(report.total_contracts, 1);
        assert_eq!(report.unique_code_hashes, 1);
        assert_eq!(report.total_code_ref_count, 2);
        assert_eq!(report.parser_relaxations.allow_u32_limit_flags, 1);
        assert_eq!(report.parser_relaxations.failed_mvp_plus_mutable_global, 1);
        assert_eq!(
            report.parser_relaxations.fixed_by_relaxation_normalization,
            1
        );
        assert_eq!(
            report
                .parser_relaxations
                .relaxation_samples
                .get("allow_u32_limit_flags")
                .map(Vec::len),
            Some(1)
        );
        let meta = report.snapshot_metadata.expect("snapshot metadata present");
        assert_eq!(meta.snapshot_version, 8);
        assert_eq!(meta.chain_id.as_deref(), Some("11".repeat(32).as_str()));
        assert_eq!(
            meta.onchain_non_standard_whitelisted_intrinsics,
            vec!["custom_op".to_owned()]
        );

        // 2. Streaming .bin.zst from reader (stdin-equivalent)
        let zst = ruzstd::encoding::compress_to_vec(
            bytes.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        let zst_report =
            scan_snapshot_reader(Cursor::new(zst), "sample.bin.zst".to_owned(), None, true)
                .expect("scan zst stream");
        assert_eq!(zst_report.total_contracts, 1);
        assert_eq!(zst_report.parser_relaxations.allow_u32_limit_flags, 1);

        // 3. Streaming .tar.gz wrapping snapshot-sample.bin (zero disk unpack!)
        let tar = build_posix_tar_entry("snapshot-sample.bin", &bytes);
        let mut gz_enc = GzEncoder::new(Vec::new(), Compression::fast());
        gz_enc.write_all(&tar).unwrap();
        let targz = gz_enc.finish().unwrap();
        let targz_report =
            scan_snapshot_reader(Cursor::new(targz), "sample.tar.gz".to_owned(), None, true)
                .expect("scan tar.gz stream");
        assert_eq!(targz_report.total_contracts, 1);
        assert_eq!(targz_report.parser_relaxations.allow_u32_limit_flags, 1);

        // 4. Verify v7 snapshot is rejected cleanly.
        let v7_bytes = SnapshotBuilder::with_version(7).finish();
        let tmp_v7 = std::env::temp_dir().join("bytecode_census_synthetic_v7.bin");
        fs::write(&tmp_v7, &v7_bytes).expect("write v7 snapshot");
        let err = scan_snapshot(&tmp_v7, false).expect_err("v7 must be rejected");
        let _ = fs::remove_file(&tmp_v7);
        assert!(
            err.to_string()
                .contains("unsupported snapshot header version 7"),
            "unexpected error: {err}"
        );
    }
}

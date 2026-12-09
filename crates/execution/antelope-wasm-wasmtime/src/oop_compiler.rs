//! Out-of-process Cranelift optimizing compiler IPC client, `.cwasm` artifact cache,
//! cryptographic envelope verification, and isolated `Module::deserialize` boundary.
//!
//! Security & DoS properties:
//! - Cranelift compilation ALWAYS runs in a separate OS child process
//!   (`antelope-cranelift-compiler`) with a hard wall-clock `compile_timeout_ms` timeout.
//! - On timeout, crash, missing worker binary, or verification error, the child process is
//!   killed and reaped cleanly and the caller transparently falls back to Winch.
//! - Every `.cwasm` artifact is framed with `(magic, protocol_version, wasmtime_version,
//!   config_fingerprint, code_hash, cwasm_sha256)` and verified BEFORE entering the single
//!   `#[allow(unsafe_code)]` [`deserialize_verified_cwasm`] boundary.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use antelope_wasm_engine::Checksum256;
use sha2::{Digest, Sha256};
use wasmtime::{Engine, Module, Precompiled};

use crate::config_builder::{SharedCompilerSettings, WASMTIME_VERSION};

/// Environment variable overriding the path to the `antelope-cranelift-compiler` binary.
pub const CRANELIFT_COMPILER_BIN_ENV: &str = "ANTELOPE_CRANELIFT_COMPILER_BIN";

/// Magic header for OOP compiler stdin requests (`Antelope Cranelift Compile`).
pub const IPC_REQ_MAGIC: [u8; 4] = *b"ACLC";

/// Magic header for OOP compiler stdout responses and verified on-disk `.cwasm` envelopes.
pub const IPC_RESP_MAGIC: [u8; 4] = *b"ACLR";

/// Binary wire protocol version for `antelope-cranelift-compiler`.
pub const IPC_PROTOCOL_VERSION: u32 = 1;

/// Maximum accepted `.cwasm` payload size (128 MiB cap against corrupt IPC framing).
const MAX_CWASM_BYTES: usize = 128 * 1024 * 1024;

/// Maximum accepted error message length from compiler worker.
const MAX_ERR_BYTES: usize = 64 * 1024;

/// Request frame sent to `antelope-cranelift-compiler` over stdin.
#[derive(Clone, Debug)]
pub struct CompileRequest {
    pub settings: SharedCompilerSettings,
    pub expected_config_fingerprint: [u8; 32],
    pub code_hash: [u8; 32],
    pub wasm_bytes: Vec<u8>,
}

/// Verified compiled response frame emitted by `antelope-cranelift-compiler` over stdout
/// (and persisted in the same verified envelope when an on-disk cache directory is configured).
#[derive(Clone, Debug)]
pub struct VerifiedCwasmEnvelope {
    pub wasmtime_version: String,
    pub config_fingerprint: [u8; 32],
    pub code_hash: [u8; 32],
    pub cwasm_sha256: [u8; 32],
    pub cwasm_bytes: Vec<u8>,
}

/// Writes a framed [`CompileRequest`] to `writer`.
pub fn write_compile_request(writer: &mut impl Write, req: &CompileRequest) -> io::Result<()> {
    writer.write_all(&IPC_REQ_MAGIC)?;
    writer.write_all(&IPC_PROTOCOL_VERSION.to_le_bytes())?;
    writer.write_all(&(req.settings.max_wasm_stack_bytes as u64).to_le_bytes())?;
    writer.write_all(&(req.settings.async_stack_size_bytes as u64).to_le_bytes())?;
    writer.write_all(&[u8::from(req.settings.allow_inlining_softfloat)])?;
    writer.write_all(&req.expected_config_fingerprint)?;
    writer.write_all(&req.code_hash)?;
    writer.write_all(&(req.wasm_bytes.len() as u64).to_le_bytes())?;
    writer.write_all(&req.wasm_bytes)?;
    writer.flush()
}

/// Reads a framed [`CompileRequest`] from `reader`.
pub fn read_compile_request(reader: &mut impl Read) -> io::Result<CompileRequest> {
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if magic != IPC_REQ_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid OOP compiler request magic",
        ));
    }

    let version = read_u32_le(reader)?;
    if version != IPC_PROTOCOL_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported OOP compiler protocol version {version}"),
        ));
    }

    let max_wasm_stack_bytes = read_u64_le(reader)? as usize;
    let async_stack_size_bytes = read_u64_le(reader)? as usize;
    let mut inline_flag = [0u8; 1];
    reader.read_exact(&mut inline_flag)?;
    let allow_inlining_softfloat = inline_flag[0] != 0;

    let mut expected_config_fingerprint = [0u8; 32];
    reader.read_exact(&mut expected_config_fingerprint)?;

    let mut code_hash = [0u8; 32];
    reader.read_exact(&mut code_hash)?;

    let wasm_len = read_u64_le(reader)? as usize;
    if wasm_len == 0 || wasm_len > MAX_CWASM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid input WASM byte length {wasm_len}"),
        ));
    }
    let mut wasm_bytes = vec![0u8; wasm_len];
    reader.read_exact(&mut wasm_bytes)?;

    Ok(CompileRequest {
        settings: SharedCompilerSettings {
            max_wasm_stack_bytes,
            async_stack_size_bytes,
            allow_inlining_softfloat,
        },
        expected_config_fingerprint,
        code_hash,
        wasm_bytes,
    })
}

/// Writes a successful `.cwasm` response envelope to `writer`.
pub fn write_compile_ok_response(
    writer: &mut impl Write,
    envelope: &VerifiedCwasmEnvelope,
) -> io::Result<()> {
    writer.write_all(&IPC_RESP_MAGIC)?;
    writer.write_all(&IPC_PROTOCOL_VERSION.to_le_bytes())?;
    writer.write_all(&[0u8])?; // status = Ok
    let ver_bytes = envelope.wasmtime_version.as_bytes();
    writer.write_all(&(ver_bytes.len() as u16).to_le_bytes())?;
    writer.write_all(ver_bytes)?;
    writer.write_all(&envelope.config_fingerprint)?;
    writer.write_all(&envelope.code_hash)?;
    writer.write_all(&envelope.cwasm_sha256)?;
    writer.write_all(&(envelope.cwasm_bytes.len() as u64).to_le_bytes())?;
    writer.write_all(&envelope.cwasm_bytes)?;
    writer.flush()
}

/// Writes an error response frame to `writer`.
pub fn write_compile_err_response(writer: &mut impl Write, message: &str) -> io::Result<()> {
    let bytes = message.as_bytes();
    let capped = &bytes[..bytes.len().min(MAX_ERR_BYTES)];
    writer.write_all(&IPC_RESP_MAGIC)?;
    writer.write_all(&IPC_PROTOCOL_VERSION.to_le_bytes())?;
    writer.write_all(&[1u8])?; // status = Err
    writer.write_all(&(capped.len() as u32).to_le_bytes())?;
    writer.write_all(capped)?;
    writer.flush()
}

/// Parses a response frame (or cached envelope file) into `Ok(envelope)` or `Err(reason)`.
pub fn read_compile_response(reader: &mut impl Read) -> Result<VerifiedCwasmEnvelope, String> {
    let mut magic = [0u8; 4];
    reader
        .read_exact(&mut magic)
        .map_err(|e| format!("failed reading response magic: {e}"))?;
    if magic != IPC_RESP_MAGIC {
        return Err("invalid OOP compiler response magic".to_owned());
    }

    let version =
        read_u32_le(reader).map_err(|e| format!("failed reading protocol version: {e}"))?;
    if version != IPC_PROTOCOL_VERSION {
        return Err(format!(
            "unsupported OOP compiler response version {version}"
        ));
    }

    let mut status = [0u8; 1];
    reader
        .read_exact(&mut status)
        .map_err(|e| format!("failed reading response status: {e}"))?;

    match status[0] {
        0 => {
            let ver_len = read_u16_le(reader)
                .map_err(|e| format!("failed reading wasmtime version length: {e}"))?
                as usize;
            if ver_len == 0 || ver_len > 64 {
                return Err(format!("invalid wasmtime version length {ver_len}"));
            }
            let mut ver_bytes = vec![0u8; ver_len];
            reader
                .read_exact(&mut ver_bytes)
                .map_err(|e| format!("failed reading wasmtime version: {e}"))?;
            let wasmtime_version = String::from_utf8(ver_bytes)
                .map_err(|e| format!("non-UTF8 wasmtime version: {e}"))?;

            let mut config_fingerprint = [0u8; 32];
            reader
                .read_exact(&mut config_fingerprint)
                .map_err(|e| format!("failed reading config fingerprint: {e}"))?;

            let mut code_hash = [0u8; 32];
            reader
                .read_exact(&mut code_hash)
                .map_err(|e| format!("failed reading code_hash: {e}"))?;

            let mut cwasm_sha256 = [0u8; 32];
            reader
                .read_exact(&mut cwasm_sha256)
                .map_err(|e| format!("failed reading cwasm_sha256: {e}"))?;

            let cwasm_len = read_u64_le(reader)
                .map_err(|e| format!("failed reading cwasm length: {e}"))?
                as usize;
            if cwasm_len == 0 || cwasm_len > MAX_CWASM_BYTES {
                return Err(format!("invalid cwasm payload length {cwasm_len}"));
            }
            let mut cwasm_bytes = vec![0u8; cwasm_len];
            reader
                .read_exact(&mut cwasm_bytes)
                .map_err(|e| format!("failed reading cwasm payload: {e}"))?;

            Ok(VerifiedCwasmEnvelope {
                wasmtime_version,
                config_fingerprint,
                code_hash,
                cwasm_sha256,
                cwasm_bytes,
            })
        }
        1 => {
            let err_len = read_u32_le(reader)
                .map_err(|e| format!("failed reading worker error length: {e}"))?
                as usize;
            let capped = err_len.min(MAX_ERR_BYTES);
            let mut err_bytes = vec![0u8; capped];
            reader
                .read_exact(&mut err_bytes)
                .map_err(|e| format!("failed reading worker error message: {e}"))?;
            Err(String::from_utf8_lossy(&err_bytes).into_owned())
        }
        other => Err(format!("unknown OOP compiler response status {other}")),
    }
}

fn read_u16_le(reader: &mut impl Read) -> io::Result<u16> {
    let mut buf = [0u8; 2];
    reader.read_exact(&mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32_le(reader: &mut impl Read) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64_le(reader: &mut impl Read) -> io::Result<u64> {
    let mut buf = [0u8; 8];
    reader.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

/// Key uniquely identifying a cached `.cwasm` module by `(code_hash, rewritten_wasm_sha256,
/// config_fingerprint)`. Including `rewritten_wasm_sha256` ensures Approach A vs Approach B
/// or different `CallDepthPolicy` rewrites of the same source `code_hash` never collide.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) struct CwasmCacheKey {
    pub code_hash: [u8; 32],
    pub rewritten_sha256: [u8; 32],
    pub config_fingerprint: [u8; 32],
}

impl CwasmCacheKey {
    pub(crate) fn new(
        code_hash: Checksum256,
        rewritten_wasm: &[u8],
        config_fingerprint: [u8; 32],
    ) -> Self {
        let rewritten_sha256: [u8; 32] = Sha256::digest(rewritten_wasm).into();
        Self {
            code_hash: code_hash.0,
            rewritten_sha256,
            config_fingerprint,
        }
    }

    fn cache_filename(&self) -> String {
        // Bind filename to Wasmtime version + config fingerprint prefix + code_hash + rewritten hash.
        format!(
            "cwasm-v{}-{}-{}-{}.aclr",
            WASMTIME_VERSION,
            hex::encode(&self.config_fingerprint[..8]),
            hex::encode(&self.code_hash[..8]),
            hex::encode(&self.rewritten_sha256[..8]),
        )
    }
}

/// Default maximum compiled Cranelift modules retained in [`OopCraneliftCache`] RAM (PRR-076).
pub const DEFAULT_OOP_CACHE_MAX_MODULES: usize = 512;

/// Default maximum cumulative `.cwasm` bytes retained in [`OopCraneliftCache`] RAM (256 MiB, PRR-076).
pub const DEFAULT_OOP_CACHE_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Default maximum failed/timed-out OOP Cranelift keys retained in the negative cache (PRR-038).
pub const DEFAULT_OOP_NEGATIVE_CACHE_MAX_ENTRIES: usize = 1_024;

/// Telemetry snapshot for [`OopCraneliftCache`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct OopCacheStats {
    /// Compiled Cranelift modules currently resident in the bounded in-memory LRU cache.
    pub modules: usize,
    /// Cumulative `.cwasm` byte size of currently resident modules.
    pub bytes: usize,
    /// Cumulative LRU evictions from the positive in-memory cache.
    pub evictions: u64,
    /// Failed/timed-out keys currently resident in the bounded negative cache.
    pub negative_entries: usize,
    /// Cumulative negative-cache hits that bypassed re-spawning the OOP compiler.
    pub negative_hits: u64,
}

struct CachedModuleEntry {
    module: Arc<Module>,
    cwasm_bytes: usize,
    seq: u64,
}

struct NegativeCacheEntry {
    reason: Arc<str>,
    seq: u64,
}

struct OopCacheInner {
    entries: HashMap<CwasmCacheKey, CachedModuleEntry>,
    lru_order: VecDeque<(CwasmCacheKey, u64)>,
    total_bytes: usize,
    max_modules: usize,
    max_bytes: usize,
    evictions: u64,
    negative: HashMap<CwasmCacheKey, NegativeCacheEntry>,
    negative_order: VecDeque<(CwasmCacheKey, u64)>,
    max_negative_entries: usize,
    negative_hits: u64,
    next_seq: u64,
}

impl OopCacheInner {
    fn new(max_modules: usize, max_bytes: usize, max_negative_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: VecDeque::new(),
            total_bytes: 0,
            max_modules,
            max_bytes,
            evictions: 0,
            negative: HashMap::new(),
            negative_order: VecDeque::new(),
            max_negative_entries,
            negative_hits: 0,
            next_seq: 1,
        }
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        s
    }

    fn evict_positive_to_budget(&mut self) {
        while self.entries.len() > self.max_modules
            || (!self.entries.is_empty() && self.total_bytes > self.max_bytes)
        {
            let Some((key, seq)) = self.lru_order.pop_front() else {
                break;
            };
            let is_live = self.entries.get(&key).is_some_and(|e| e.seq == seq);
            if is_live && let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.cwasm_bytes);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        if self.lru_order.len() > self.entries.len().saturating_mul(4).max(64) {
            self.lru_order
                .retain(|(k, seq)| self.entries.get(k).is_some_and(|e| e.seq == *seq));
        }
    }

    fn evict_negative_to_budget(&mut self) {
        while self.negative.len() > self.max_negative_entries {
            let Some((key, seq)) = self.negative_order.pop_front() else {
                break;
            };
            let is_live = self.negative.get(&key).is_some_and(|e| e.seq == seq);
            if is_live {
                self.negative.remove(&key);
            }
        }
        if self.negative_order.len() > self.negative.len().saturating_mul(4).max(64) {
            self.negative_order
                .retain(|(k, seq)| self.negative.get(k).is_some_and(|e| e.seq == *seq));
        }
    }
}

/// Thread-safe bounded LRU in-memory + negative cache for OOP Cranelift `.cwasm` modules
/// (PRR-038, PRR-076).
pub(crate) struct OopCraneliftCache {
    inner: Mutex<OopCacheInner>,
}

impl Default for OopCraneliftCache {
    fn default() -> Self {
        Self::new(
            DEFAULT_OOP_CACHE_MAX_MODULES,
            DEFAULT_OOP_CACHE_MAX_BYTES,
            DEFAULT_OOP_NEGATIVE_CACHE_MAX_ENTRIES,
        )
    }
}

impl OopCraneliftCache {
    pub(crate) fn new(max_modules: usize, max_bytes: usize, max_negative_entries: usize) -> Self {
        Self {
            inner: Mutex::new(OopCacheInner::new(
                max_modules,
                max_bytes,
                max_negative_entries,
            )),
        }
    }

    pub(crate) fn reconfigure_limits(
        &self,
        max_modules: usize,
        max_bytes: usize,
        max_negative_entries: usize,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.max_modules = max_modules;
            guard.max_bytes = max_bytes;
            guard.max_negative_entries = max_negative_entries;
            guard.evict_positive_to_budget();
            guard.evict_negative_to_budget();
        }
    }

    pub(crate) fn get_in_memory(&self, key: &CwasmCacheKey) -> Option<Arc<Module>> {
        let mut guard = self.inner.lock().ok()?;
        let inner = &mut *guard;
        let seq = inner.alloc_seq();
        let module = {
            let entry = inner.entries.get_mut(key)?;
            entry.seq = seq;
            Arc::clone(&entry.module)
        };
        inner.lru_order.push_back((*key, seq));
        if inner.lru_order.len() > inner.entries.len().saturating_mul(4).max(64) {
            let entries = &inner.entries;
            inner
                .lru_order
                .retain(|(k, s)| entries.get(k).is_some_and(|e| e.seq == *s));
        }
        Some(module)
    }

    pub(crate) fn insert_in_memory(
        &self,
        key: CwasmCacheKey,
        module: Arc<Module>,
        cwasm_bytes: usize,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.negative.remove(&key);
            if guard.max_modules == 0 || cwasm_bytes > guard.max_bytes {
                return;
            }
            let seq = guard.alloc_seq();
            if let Some(prev) = guard.entries.insert(
                key,
                CachedModuleEntry {
                    module,
                    cwasm_bytes,
                    seq,
                },
            ) {
                guard.total_bytes = guard.total_bytes.saturating_sub(prev.cwasm_bytes);
            }
            guard.total_bytes = guard.total_bytes.saturating_add(cwasm_bytes);
            guard.lru_order.push_back((key, seq));
            guard.evict_positive_to_budget();
        }
    }

    pub(crate) fn get_negative(&self, key: &CwasmCacheKey) -> Option<Arc<str>> {
        let mut guard = self.inner.lock().ok()?;
        let inner = &mut *guard;
        let seq = inner.alloc_seq();
        let reason = {
            let entry = inner.negative.get_mut(key)?;
            entry.seq = seq;
            Arc::clone(&entry.reason)
        };
        inner.negative_hits = inner.negative_hits.saturating_add(1);
        inner.negative_order.push_back((*key, seq));
        if inner.negative_order.len() > inner.negative.len().saturating_mul(4).max(64) {
            let neg = &inner.negative;
            inner
                .negative_order
                .retain(|(k, s)| neg.get(k).is_some_and(|e| e.seq == *s));
        }
        Some(reason)
    }

    pub(crate) fn insert_negative(&self, key: CwasmCacheKey, reason: Arc<str>) {
        if let Ok(mut guard) = self.inner.lock() {
            if guard.max_negative_entries == 0 {
                return;
            }
            let seq = guard.alloc_seq();
            guard
                .negative
                .insert(key, NegativeCacheEntry { reason, seq });
            guard.negative_order.push_back((key, seq));
            guard.evict_negative_to_budget();
        }
    }

    pub(crate) fn stats(&self) -> OopCacheStats {
        match self.inner.lock() {
            Ok(guard) => OopCacheStats {
                modules: guard.entries.len(),
                bytes: guard.total_bytes,
                evictions: guard.evictions,
                negative_entries: guard.negative.len(),
                negative_hits: guard.negative_hits,
            },
            Err(_) => OopCacheStats::default(),
        }
    }
}

/// Discovers the `antelope-cranelift-compiler` worker binary using explicit config override,
/// environment variable, or paths adjacent to `std::env::current_exe()`.
pub(crate) fn resolve_compiler_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(format!(
            "configured antelope-cranelift-compiler path does not exist: {}",
            path.display()
        ));
    }

    if let Ok(env_path) = std::env::var(CRANELIFT_COMPILER_BIN_ENV)
        && !env_path.is_empty()
    {
        let p = PathBuf::from(&env_path);
        if p.is_file() {
            return Ok(p);
        }
        return Err(format!(
            "{CRANELIFT_COMPILER_BIN_ENV} points to missing file: {}",
            p.display()
        ));
    }

    let bin_name = format!(
        "antelope-cranelift-compiler{}",
        std::env::consts::EXE_SUFFIX
    );
    if let Ok(exe) = std::env::current_exe() {
        // Cargo places binaries in `target/{debug,release}/`, while integration/unit tests
        // and examples may live in `deps/`, `examples/`, or `build/<crate>/<hash>/out/`.
        for ancestor in exe.ancestors().skip(1).take(6) {
            let candidate = ancestor.join(&bin_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    Err(format!(
        "could not locate `{bin_name}` worker binary (build it with `cargo build -p antelope-wasm-wasmtime --bin antelope-cranelift-compiler` or set {CRANELIFT_COMPILER_BIN_ENV})"
    ))
}

/// Monotonic suffix for atomic `.aclr` cache temp files so concurrent writers in the same
/// process never collide on a shared temp filename.
static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Looks up a previously compiled and cryptographically verified Cranelift [`Module`] from
/// the in-memory cache or optional on-disk `.aclr` cache directory without spawning
/// `antelope-cranelift-compiler`.
///
/// Cache keys bind `(code_hash, rewritten_sha256, wasmtime_version, config_fingerprint)`.
/// Any corrupt or tampered `.aclr` file fails SHA-256 / header verification inside
/// [`deserialize_verified_cwasm`] and is safely treated as a cache miss (`None`).
pub(crate) fn lookup_cached_cwasm(
    cranelift_engine: &Engine,
    cache: &OopCraneliftCache,
    expected_config_fingerprint: [u8; 32],
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    cache_dir: Option<&Path>,
) -> Option<Arc<Module>> {
    let key = CwasmCacheKey::new(code_hash, rewritten_wasm, expected_config_fingerprint);
    if let Some(cached) = cache.get_in_memory(&key) {
        return Some(cached);
    }

    let dir = cache_dir?;
    let path = dir.join(key.cache_filename());
    let mut file = fs::File::open(&path).ok()?;
    let env = read_compile_response(&mut file).ok()?;
    let module = deserialize_verified_cwasm(
        cranelift_engine,
        &env,
        expected_config_fingerprint,
        key.rewritten_sha256,
    )
    .ok()?;

    let cwasm_bytes = env.cwasm_bytes.len();
    let arc = Arc::new(module);
    cache.insert_in_memory(key, Arc::clone(&arc), cwasm_bytes);
    Some(arc)
}

/// Compiles `wasm_bytes` out-of-process using `antelope-cranelift-compiler`, enforcing a hard
/// `compile_timeout_ms` wall-clock timeout and verifying every field of the returned `.cwasm`
/// envelope before deserializing into `cranelift_engine`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_out_of_process(
    cranelift_engine: &Engine,
    cache: &OopCraneliftCache,
    settings: SharedCompilerSettings,
    expected_config_fingerprint: [u8; 32],
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    compile_timeout_ms: u64,
    compiler_bin: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Result<Arc<Module>, String> {
    compile_out_of_process_cancellable(
        cranelift_engine,
        cache,
        settings,
        expected_config_fingerprint,
        code_hash,
        rewritten_wasm,
        compile_timeout_ms,
        compiler_bin,
        cache_dir,
        None,
    )
}

/// Cancellable variant of [`compile_out_of_process`] used by background tiering workers so
/// engine shutdown (`Drop`) can promptly terminate and reap an in-flight child compiler process.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compile_out_of_process_cancellable(
    cranelift_engine: &Engine,
    cache: &OopCraneliftCache,
    settings: SharedCompilerSettings,
    expected_config_fingerprint: [u8; 32],
    code_hash: Checksum256,
    rewritten_wasm: &[u8],
    compile_timeout_ms: u64,
    compiler_bin: Option<&Path>,
    cache_dir: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Result<Arc<Module>, String> {
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err("OOP Cranelift compile cancelled on shutdown".to_owned());
    }

    if let Some(cached) = lookup_cached_cwasm(
        cranelift_engine,
        cache,
        expected_config_fingerprint,
        code_hash,
        rewritten_wasm,
        cache_dir,
    ) {
        return Ok(cached);
    }

    let key = CwasmCacheKey::new(code_hash, rewritten_wasm, expected_config_fingerprint);
    // PRR-038: Short-circuit previously failed or timed-out compile bombs immediately without
    // spawning a child compiler process or stalling the consensus thread.
    if let Some(neg_reason) = cache.get_negative(&key) {
        return Err(neg_reason.to_string());
    }

    let bin_path = resolve_compiler_binary(compiler_bin)?;

    let mut child = match Command::new(&bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            let reason = format!("failed to spawn OOP compiler `{}`: {e}", bin_path.display());
            cache.insert_negative(key, Arc::from(reason.as_str()));
            return Err(reason);
        }
    };

    let req = CompileRequest {
        settings,
        expected_config_fingerprint,
        // Bind the IPC envelope's code_hash field to `rewritten_sha256` so every distinct
        // rewritten bytecode artifact is cryptographically tied to its exact `.cwasm`.
        code_hash: key.rewritten_sha256,
        wasm_bytes: rewritten_wasm.to_vec(),
    };

    // Write request on a helper thread so large WASM modules cannot deadlock on OS pipe buffers.
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "OOP compiler stdin pipe unavailable".to_owned())?;
    let writer_handle = thread::spawn(move || -> io::Result<()> {
        let res = write_compile_request(&mut stdin, &req);
        drop(stdin);
        res
    });

    // Read stdout and stderr concurrently so pipes never fill and stall the child.
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "OOP compiler stdout pipe unavailable".to_owned())?;
    let stdout_handle = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stdout.read_to_end(&mut buf)?;
        Ok(buf)
    });

    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| "OOP compiler stderr pipe unavailable".to_owned())?;
    let stderr_handle = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut buf = Vec::new();
        stderr.read_to_end(&mut buf)?;
        Ok(buf)
    });

    let deadline = Instant::now() + Duration::from_millis(compile_timeout_ms);
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err("OOP Cranelift compile cancelled on shutdown".to_owned());
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = writer_handle.join();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    let reason =
                        format!("OOP Cranelift compile timeout exceeded ({compile_timeout_ms} ms)");
                    cache.insert_negative(key, Arc::from(reason.as_str()));
                    return Err(reason);
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer_handle.join();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                let reason = format!("failed polling OOP compiler process: {e}");
                cache.insert_negative(key, Arc::from(reason.as_str()));
                return Err(reason);
            }
        }
    };

    let write_res = writer_handle
        .join()
        .map_err(|_| "OOP compiler stdin writer thread panicked".to_owned())?;
    let stdout_bytes = stdout_handle
        .join()
        .map_err(|_| "OOP compiler stdout reader thread panicked".to_owned())?
        .map_err(|e| format!("failed reading OOP compiler stdout: {e}"))?;
    let stderr_bytes = stderr_handle
        .join()
        .map_err(|_| "OOP compiler stderr reader thread panicked".to_owned())?
        .unwrap_or_default();

    if !exit_status.success() {
        let err_tail = String::from_utf8_lossy(&stderr_bytes);
        let reason = if !stdout_bytes.is_empty()
            && let Err(msg) = read_compile_response(&mut stdout_bytes.as_slice())
        {
            format!("OOP compiler exited with {exit_status}: {msg}")
        } else {
            format!(
                "OOP compiler exited with {exit_status}: {}",
                err_tail.trim()
            )
        };
        cache.insert_negative(key, Arc::from(reason.as_str()));
        return Err(reason);
    }

    if let Err(e) = write_res {
        let reason = format!("failed writing request to OOP compiler: {e}");
        cache.insert_negative(key, Arc::from(reason.as_str()));
        return Err(reason);
    }

    let envelope = match read_compile_response(&mut stdout_bytes.as_slice()) {
        Ok(env) => env,
        Err(reason) => {
            cache.insert_negative(key, Arc::from(reason.as_str()));
            return Err(reason);
        }
    };
    let module = match deserialize_verified_cwasm(
        cranelift_engine,
        &envelope,
        expected_config_fingerprint,
        key.rewritten_sha256,
    ) {
        Ok(m) => m,
        Err(reason) => {
            cache.insert_negative(key, Arc::from(reason.as_str()));
            return Err(reason);
        }
    };

    // Persist verified envelope atomically to cache_dir if configured.
    if let Some(dir) = cache_dir
        && fs::create_dir_all(dir).is_ok()
    {
        let final_path = dir.join(key.cache_filename());
        let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!(
            "{}.tmp-{}-{seq}",
            key.cache_filename(),
            std::process::id()
        ));
        if let Ok(mut f) = fs::File::create(&tmp_path)
            && write_compile_ok_response(&mut f, &envelope).is_ok()
            && f.sync_all().is_ok()
        {
            drop(f);
            if fs::rename(&tmp_path, &final_path).is_err() {
                let _ = fs::remove_file(&tmp_path);
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
        }
    }

    let cwasm_bytes = envelope.cwasm_bytes.len();
    let arc = Arc::new(module);
    cache.insert_in_memory(key, Arc::clone(&arc), cwasm_bytes);
    Ok(arc)
}

/// Verifies every cryptographic and compatibility header on `envelope` and then
/// deserializes the precompiled `.cwasm` bytes into `cranelift_engine`.
///
/// This function is the **ONLY** `.cwasm` deserialization boundary in the workspace.
#[allow(unsafe_code)]
pub(crate) fn deserialize_verified_cwasm(
    cranelift_engine: &Engine,
    envelope: &VerifiedCwasmEnvelope,
    expected_config_fingerprint: [u8; 32],
    expected_code_hash: [u8; 32],
) -> Result<Module, String> {
    if envelope.wasmtime_version != WASMTIME_VERSION {
        return Err(format!(
            "cwasm Wasmtime version mismatch: got `{}`, expected `{WASMTIME_VERSION}`",
            envelope.wasmtime_version
        ));
    }
    if envelope.config_fingerprint != expected_config_fingerprint {
        return Err("cwasm config fingerprint mismatch".to_owned());
    }
    if envelope.code_hash != expected_code_hash {
        return Err("cwasm code_hash mismatch".to_owned());
    }
    let actual_sha256: [u8; 32] = Sha256::digest(&envelope.cwasm_bytes).into();
    if actual_sha256 != envelope.cwasm_sha256 {
        return Err("cwasm SHA-256 integrity verification failed".to_owned());
    }
    if Engine::detect_precompiled(&envelope.cwasm_bytes) != Some(Precompiled::Module) {
        return Err("cwasm payload failed Engine::detect_precompiled(Module) check".to_owned());
    }

    // SAFETY:
    // 1. `envelope.cwasm_bytes` was produced by our own workspace `antelope-cranelift-compiler`
    //    binary linked against the identical `wasmtime` version (`WASMTIME_VERSION`), verified
    //    above against `expected_config_fingerprint` (which hashes `WASMTIME_VERSION`, host
    //    arch/OS, stack/inlining settings, and `cranelift_engine.precompile_compatibility_hash()`).
    // 2. Payload integrity was cryptographically verified via `Sha256::digest == cwasm_sha256`,
    //    code identity matched `expected_code_hash`, and `Engine::detect_precompiled` confirmed
    //    the bytes are a valid Wasmtime precompiled module header.
    // 3. No untrusted external bytes are ever passed to `Module::deserialize`.
    unsafe { Module::deserialize(cranelift_engine, &envelope.cwasm_bytes) }
        .map_err(|err| format!("Wasmtime Module::deserialize failed: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_module(engine: &Engine) -> Arc<Module> {
        let wasm = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
        Arc::new(Module::new(engine, wasm).expect("compile empty wasm"))
    }

    fn key_for(tag: u8) -> CwasmCacheKey {
        CwasmCacheKey::new(Checksum256::from_bytes([tag; 32]), &[tag], [tag; 32])
    }

    #[test]
    fn prr076_oop_cache_enforces_lru_module_count_byte_budget_and_negative_cap() {
        let engine = Engine::default();
        let m1 = minimal_module(&engine);
        let m2 = minimal_module(&engine);
        let m3 = minimal_module(&engine);
        let k1 = key_for(1);
        let k2 = key_for(2);
        let k3 = key_for(3);

        // 1. Module-count LRU eviction (max_modules = 2).
        let cache = OopCraneliftCache::new(2, 1024 * 1024, 2);
        cache.insert_in_memory(k1, Arc::clone(&m1), 100);
        cache.insert_in_memory(k2, Arc::clone(&m2), 100);
        // Touch k1 so k2 becomes the LRU victim.
        assert!(cache.get_in_memory(&k1).is_some());
        cache.insert_in_memory(k3, Arc::clone(&m3), 100);
        assert!(cache.get_in_memory(&k1).is_some(), "MRU entry k1 must stay");
        assert!(cache.get_in_memory(&k3).is_some(), "new entry k3 must stay");
        assert!(
            cache.get_in_memory(&k2).is_none(),
            "LRU entry k2 must be evicted"
        );
        let st = cache.stats();
        assert_eq!(st.modules, 2);
        assert_eq!(st.bytes, 200);
        assert_eq!(st.evictions, 1);

        // 2. Byte-budget LRU eviction + oversized module skip.
        cache.reconfigure_limits(16, 150, 2);
        assert!(cache.stats().bytes <= 150);
        assert_eq!(cache.stats().modules, 1);
        // Oversized entry (> max_bytes = 150) is safely skipped without wiping existing entry.
        cache.insert_in_memory(k2, Arc::clone(&m2), 999);
        assert!(cache.get_in_memory(&k2).is_none());
        assert_eq!(cache.stats().modules, 1);
        assert!(cache.stats().bytes <= 150);

        // 3. Bounded negative LRU cache (max_negative_entries = 2) + positive insert invalidation.
        cache.insert_negative(k1, Arc::from("timeout-1"));
        cache.insert_negative(k2, Arc::from("timeout-2"));
        assert_eq!(cache.get_negative(&k1).as_deref(), Some("timeout-1"));
        assert_eq!(cache.stats().negative_hits, 1);
        // Inserting k3 evicts k2 (LRU negative entry), keeping k1 and k3.
        cache.insert_negative(k3, Arc::from("timeout-3"));
        assert_eq!(cache.stats().negative_entries, 2);
        assert!(cache.get_negative(&k2).is_none());
        assert_eq!(cache.get_negative(&k1).as_deref(), Some("timeout-1"));
        // Positive insert for k1 clears its negative cache entry.
        cache.insert_in_memory(k1, Arc::clone(&m1), 100);
        assert!(cache.get_negative(&k1).is_none());
    }
}

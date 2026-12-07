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

use std::collections::HashMap;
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

/// Thread-safe in-memory + optional on-disk cache for OOP Cranelift `.cwasm` modules.
#[derive(Default)]
pub(crate) struct OopCraneliftCache {
    memory: Mutex<HashMap<CwasmCacheKey, Arc<Module>>>,
}

impl OopCraneliftCache {
    pub(crate) fn get_in_memory(&self, key: &CwasmCacheKey) -> Option<Arc<Module>> {
        self.memory
            .lock()
            .ok()
            .and_then(|map| map.get(key).cloned())
    }

    pub(crate) fn insert_in_memory(&self, key: CwasmCacheKey, module: Arc<Module>) {
        if let Ok(mut map) = self.memory.lock() {
            map.insert(key, module);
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

    let arc = Arc::new(module);
    cache.insert_in_memory(key, Arc::clone(&arc));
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
    let bin_path = resolve_compiler_binary(compiler_bin)?;

    let mut child = Command::new(&bin_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn OOP compiler `{}`: {e}", bin_path.display()))?;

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
                    return Err(format!(
                        "OOP Cranelift compile timeout exceeded ({compile_timeout_ms} ms)"
                    ));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = writer_handle.join();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("failed polling OOP compiler process: {e}"));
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
        if !stdout_bytes.is_empty()
            && let Err(msg) = read_compile_response(&mut stdout_bytes.as_slice())
        {
            return Err(format!("OOP compiler exited with {exit_status}: {msg}"));
        }
        return Err(format!(
            "OOP compiler exited with {exit_status}: {}",
            err_tail.trim()
        ));
    }

    if let Err(e) = write_res {
        return Err(format!("failed writing request to OOP compiler: {e}"));
    }

    let envelope = read_compile_response(&mut stdout_bytes.as_slice())?;
    let module = deserialize_verified_cwasm(
        cranelift_engine,
        &envelope,
        expected_config_fingerprint,
        key.rewritten_sha256,
    )?;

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

    let arc = Arc::new(module);
    cache.insert_in_memory(key, Arc::clone(&arc));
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

//! Multi-frontend smart contract compiler (`Rust` `#![no_std]` -> strict Spring `(0, 0)` MVP WASM,
//! `Wat`, `CppCdt`, and `RawWasm`) plus host toolchain capability probing.

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use antelope_primitives::Checksum256;
use antelope_wasm_frontend::{
    FEAT_ALL, FrontendError, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::abi_gen::{CompiledAbi, synthesize_and_compile_abi};
use crate::rust_sdk::wrap_rust_contract_source;
use crate::source_policy::{
    SOURCE_POLICY_HINT, SourcePolicyViolation, check_cpp_source, check_rust_source,
};
use crate::types::{
    CompileDiagnostic, CompileRequest, CompiledContract, CompilerFrontend, DiagnosticLevel,
};

/// Default hard wall-clock timeout for external compiler invocations (`rustc`, `cdt-cpp`, `docker`).
pub const DEFAULT_COMPILE_TIMEOUT: Duration = Duration::from_secs(30);

/// Default stack size passed to `rust-lld` (`16 KiB`), keeping active `.data`/`.rodata`
/// segments well below Spring's `max_linear_memory_init = 65536` ceiling.
const RUST_WASM_STACK_SIZE_BYTES: u32 = 16_384;

/// Default Docker image used when `cdt-cpp`/`eosio-cpp` is absent locally but Docker is installed.
const CDT_DOCKER_IMAGE: &str = "ghcr.io/antelopeio/cdt:latest";

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Detected host compilation toolchain capabilities for all four contract frontends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerCapabilities {
    /// Whether `rustc` is available on `PATH`.
    pub rustc_available: bool,
    /// `rustc --version` output string when available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rustc_version: Option<String>,
    /// Whether the `wasm32-unknown-unknown` target sysroot is installed.
    pub wasm32_target_available: bool,
    /// `true` iff `CompilerFrontend::Rust` can compile contracts on this host.
    pub rust_frontend_ready: bool,
    /// Always `true` (built-in `wat` parser).
    pub wat_frontend_ready: bool,
    /// Always `true` (built-in `antelope-wasm-frontend` Spring `(0, 0)` validator).
    pub raw_wasm_frontend_ready: bool,
    /// Whether a local Antelope C++ CDT binary (`cdt-cpp` or `eosio-cpp`) was detected.
    pub cdt_cpp_available: bool,
    /// Name of the detected local CDT binary (`"cdt-cpp"` or `"eosio-cpp"`), if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdt_binary: Option<String>,
    /// Version output of the detected local CDT binary, if present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdt_version: Option<String>,
    /// Whether `docker` is available on `PATH` for containerized CDT compilation.
    pub docker_available: bool,
    /// `true` iff `CompilerFrontend::CppCdt` can attempt compilation (native CDT or Docker).
    pub cpp_cdt_frontend_ready: bool,
}

/// Structured compilation error returned when a frontend cannot produce a WASM artifact
/// (syntax/type error, invalid base64/hex, missing CDT toolchain, compile timeout, or invalid ABI).
#[derive(Debug, Clone, Error, Serialize, Deserialize)]
#[error("{message}")]
pub struct CompileError {
    /// Machine-readable error category code.
    pub code: String,
    /// Human-readable summary message.
    pub message: String,
    /// Structured compiler, ABI, or validator diagnostics (with line/column & AI hints).
    pub diagnostics: Vec<CompileDiagnostic>,
}

impl CompileError {
    fn single(
        code: impl Into<String>,
        message: impl Into<String>,
        line: Option<u32>,
        column: Option<u32>,
        hint: Option<String>,
    ) -> Self {
        let code_s = code.into();
        let msg_s = message.into();
        let diag = CompileDiagnostic {
            level: DiagnosticLevel::Error,
            code: code_s.clone(),
            message: msg_s.clone(),
            line,
            column,
            hint,
        };
        Self {
            code: code_s,
            message: msg_s,
            diagnostics: vec![diag],
        }
    }
}

/// Multi-frontend Antelope smart contract compiler & Spring `(0, 0)` validator.
#[derive(Debug, Clone)]
pub struct ContractCompiler {
    compile_timeout: Duration,
    wasm_config: WasmConfig,
    feature_mask: u32,
}

impl Default for ContractCompiler {
    fn default() -> Self {
        Self::new()
    }
}

impl ContractCompiler {
    /// Constructs a compiler using Spring default `WasmConfig`, all protocol-feature intrinsics
    /// (`FEAT_ALL`), and [`DEFAULT_COMPILE_TIMEOUT`].
    pub const fn new() -> Self {
        Self {
            compile_timeout: DEFAULT_COMPILE_TIMEOUT,
            wasm_config: WasmConfig::SPRING_DEFAULT,
            feature_mask: FEAT_ALL,
        }
    }

    /// Overrides the hard wall-clock timeout for external compiler processes.
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.compile_timeout = timeout;
        self
    }

    /// Overrides the consensus [`WasmConfig`] used during Spring `(0, 0)` validation.
    pub const fn with_wasm_config(mut self, config: WasmConfig) -> Self {
        self.wasm_config = config;
        self
    }

    /// Overrides the active Antelope protocol-feature bitmask (`FEAT_GENESIS`..`FEAT_ALL`).
    pub const fn with_feature_mask(mut self, feature_mask: u32) -> Self {
        self.feature_mask = feature_mask;
        self
    }

    /// Probes host compilation toolchain availability (`rustc`, `wasm32-unknown-unknown`,
    /// `wat`, `cdt-cpp`/`eosio-cpp`, `docker`).
    pub fn capabilities(&self) -> CompilerCapabilities {
        probe_capabilities()
    }

    /// Compiles and/or validates a smart contract request across any [`CompilerFrontend`].
    pub fn compile(&self, req: &CompileRequest) -> Result<CompiledContract, CompileError> {
        let started = Instant::now();
        let mut diagnostics = Vec::new();

        // Defense in depth: reject sources that would make the host compiler read files outside
        // the temporary workspace (or its environment) before any toolchain is invoked.
        let policy = match req.frontend {
            CompilerFrontend::Rust => check_rust_source(&req.source),
            CompilerFrontend::CppCdt => check_cpp_source(&req.source),
            CompilerFrontend::Wat | CompilerFrontend::RawWasm => Ok(()),
        };
        policy.map_err(source_policy_error)?;

        let (wasm_bytes, generated_abi_json) = match req.frontend {
            CompilerFrontend::Rust => {
                let wasm = self.compile_rust(req, &mut diagnostics)?;
                (wasm, None)
            }
            CompilerFrontend::Wat => {
                let wasm = self.compile_wat(req)?;
                (wasm, None)
            }
            CompilerFrontend::CppCdt => self.compile_cpp_cdt(req, &mut diagnostics)?,
            CompilerFrontend::RawWasm => {
                let wasm = decode_raw_wasm(&req.source)?;
                (wasm, None)
            }
        };

        // Resolve ABI: explicit request `abi_json` > C++ CDT generated `.abi` > `//@abi` annotations.
        let effective_explicit_abi = req
            .abi_json
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(generated_abi_json.as_deref());

        let compiled_abi: Option<CompiledAbi> =
            synthesize_and_compile_abi(&req.source, effective_explicit_abi).map_err(|err| {
                let diag = err.to_diagnostic();
                CompileError {
                    code: diag.code.clone(),
                    message: err.to_string(),
                    diagnostics: vec![diag],
                }
            })?;

        let (abi_json, abi_binary) = match compiled_abi {
            Some(a) => (Some(a.abi_json), a.abi_binary),
            None => (None, Vec::new()),
        };

        // Compute SHA-256 `code_hash` and run strict Spring `(0, 0)` Setcode validation.
        let hash_bytes: [u8; 32] = Sha256::digest(&wasm_bytes).into();
        let code_hash = Checksum256(hash_bytes);
        let code_hash_hex = hex::encode(hash_bytes);

        let env_imports = extract_wasm_env_imports(&wasm_bytes);
        let frontend = WasmFrontend::for_wasmi();
        let whitelist = whitelisted_intrinsics_for_mask(self.feature_mask);

        let (mvp_valid, uses_floats, uses_memory_grow) = match frontend.validate(
            code_hash,
            &wasm_bytes,
            ValidationMode::Setcode,
            &self.wasm_config,
            &whitelist,
        ) {
            Ok(validated) => (
                true,
                !validated.used_softfloat_ops.is_empty(),
                validated.uses_memory_grow,
            ),
            Err(err) => {
                diagnostics.push(frontend_error_to_diagnostic(&err));
                (false, false, false)
            }
        };

        Ok(CompiledContract {
            name: req.name.clone(),
            frontend: req.frontend,
            wasm_bytes,
            code_hash_hex,
            abi_json,
            abi_binary,
            compile_ms: started.elapsed().as_millis() as u64,
            mvp_valid,
            env_imports,
            uses_floats,
            uses_memory_grow,
            diagnostics,
        })
    }

    fn compile_wat(&self, req: &CompileRequest) -> Result<Vec<u8>, CompileError> {
        wat::parse_str(&req.source).map_err(|err| {
            let msg = err.to_string();
            let (line, col) = extract_wat_line_col(&msg);
            CompileError::single(
                "WAT_SYNTAX_ERROR",
                format!("WAT parse error: {msg}"),
                line,
                col,
                Some(
                    "Check S-expression parentheses, instruction names, and WebAssembly 1.0 MVP syntax."
                        .to_owned(),
                ),
            )
        })
    }

    fn compile_rust(
        &self,
        req: &CompileRequest,
        diagnostics: &mut Vec<CompileDiagnostic>,
    ) -> Result<Vec<u8>, CompileError> {
        let caps = probe_capabilities();
        if !caps.rustc_available {
            return Err(CompileError::single(
                "RUSTC_NOT_FOUND",
                "rustc compiler was not found on PATH",
                None,
                None,
                Some(
                    "Install Rust via https://rustup.rs and add target `wasm32-unknown-unknown` (`rustup target add wasm32-unknown-unknown`), or use `frontend: \"wat\"`."
                        .to_owned(),
                ),
            ));
        }
        if !caps.wasm32_target_available {
            return Err(CompileError::single(
                "WASM32_TARGET_MISSING",
                "rustc is installed, but the `wasm32-unknown-unknown` target is not installed",
                None,
                None,
                Some(
                    "Install the WASM target with `rustup target add wasm32-unknown-unknown`."
                        .to_owned(),
                ),
            ));
        }

        let temp_dir = TempDirGuard::create("rust")?;
        let wrapped = wrap_rust_contract_source(&req.source);
        let lib_path = temp_dir.path().join("lib.rs");
        let sdk_path = temp_dir.path().join("antelope_sdk.rs");
        let out_wasm = temp_dir.path().join("contract.wasm");
        let out_dep_info = temp_dir.path().join("contract.d");

        std::fs::write(&lib_path, &wrapped.lib_rs).map_err(|e| {
            CompileError::single(
                "IO_ERROR",
                format!("failed writing temporary lib.rs: {e}"),
                None,
                None,
                None,
            )
        })?;
        std::fs::write(&sdk_path, &wrapped.sdk_rs).map_err(|e| {
            CompileError::single(
                "IO_ERROR",
                format!("failed writing temporary antelope_sdk.rs: {e}"),
                None,
                None,
                None,
            )
        })?;

        let crate_name = sanitize_crate_ident(&req.name);
        let stack_arg = format!("-zstack-size={RUST_WASM_STACK_SIZE_BYTES}");

        let virtual_root = virtual_workspace_root(temp_dir.path());
        let mut cmd = Command::new("rustc");
        // `RUSTC_BOOTSTRAP` would let `#![feature(...)]` (e.g. inline asm on wasm32) bypass the
        // stable-toolchain assumptions of the source policy.
        cmd.env_remove("RUSTC_BOOTSTRAP");
        cmd.arg("--edition=2021")
            .arg("--target=wasm32-unknown-unknown")
            .arg("--crate-type=cdylib")
            .arg("--crate-name")
            .arg(&crate_name)
            .arg("--error-format=json")
            .arg("-C")
            .arg("opt-level=z")
            .arg("-C")
            .arg("lto=fat")
            .arg("-C")
            .arg("panic=abort")
            .arg("-C")
            .arg("strip=symbols")
            .arg("-C")
            .arg("target-cpu=mvp")
            .arg("-C")
            .arg("target-feature=-sign-ext,-mutable-globals,-bulk-memory,-reference-types,-nontrapping-fptoint,-multivalue")
            .arg("-C")
            .arg(format!("link-arg={stack_arg}"))
            .arg("--emit")
            .arg(emit_path_arg("link", &out_wasm))
            .arg("--emit")
            .arg(emit_path_arg("dep-info", &out_dep_info))
            // Keep the host temp path (which includes the OS user name) out of `file!()`, panic
            // locations and diagnostics. dep-info keeps the real paths, which the check below
            // relies on.
            .arg(remap_path_prefix_arg(temp_dir.path(), &virtual_root))
            .arg(&lib_path);

        let output = run_command_with_timeout(cmd, self.compile_timeout).map_err(|e| {
            CompileError::single(
                "RUSTC_EXEC_ERROR",
                e,
                None,
                None,
                Some(
                    "Ensure `rustc` is executable and not blocked by timeout or permissions."
                        .to_owned(),
                ),
            )
        })?;

        let stderr_str = String::from_utf8_lossy(&output.stderr);
        let parsed_diags = parse_rustc_json_diagnostics(&stderr_str, wrapped.header_lines);

        if !output.status.success() {
            // Second policy layer for failed builds: never echo diagnostics back to the caller
            // when the build read a file outside the workspace. rustc writes dep-info once macro
            // expansion finished (so later errors such as a const-eval panic quoting an included
            // file are covered); earlier failures are covered by inspecting diagnostic spans.
            let dep_info_violation = out_dep_info.exists()
                && verify_rust_dep_info(&out_dep_info, temp_dir.path()).is_err();
            if dep_info_violation
                || rustc_diagnostics_reference_outside_files(
                    &stderr_str,
                    &[temp_dir.path().to_string_lossy().into_owned(), virtual_root],
                )
            {
                return Err(CompileError::single(
                    "SOURCE_POLICY_VIOLATION",
                    "contract build failed while referencing a file outside its temporary workspace; compiler diagnostics were withheld",
                    None,
                    None,
                    Some(SOURCE_POLICY_HINT.to_owned()),
                ));
            }
            let mut err_diags = parsed_diags;
            if err_diags.is_empty() {
                let fallback = stderr_str.trim();
                err_diags.push(CompileDiagnostic {
                    level: DiagnosticLevel::Error,
                    code: "RUSTC_FAILED".to_owned(),
                    message: if fallback.is_empty() {
                        format!("rustc exited with status {}", output.status)
                    } else {
                        fallback.to_owned()
                    },
                    line: None,
                    column: None,
                    hint: Some(
                        "Verify your contract uses `#![no_std]`-compatible Rust and exports `#[no_mangle] pub extern \"C\" fn apply(receiver: u64, code: u64, action: u64)`."
                            .to_owned(),
                    ),
                });
            }
            let summary = err_diags
                .iter()
                .find(|d| d.level == DiagnosticLevel::Error)
                .map(|d| d.message.clone())
                .unwrap_or_else(|| "Rust contract compilation failed".to_owned());
            return Err(CompileError {
                code: "RUSTC_COMPILE_ERROR".to_owned(),
                message: summary,
                diagnostics: err_diags,
            });
        }

        // Second policy layer: prove from rustc's own dep-info that the build only read files in
        // its temporary workspace and tracked no environment variables.
        verify_rust_dep_info(&out_dep_info, temp_dir.path())?;

        // Preserve any non-fatal compiler warnings.
        diagnostics.extend(parsed_diags);

        let raw_wasm = std::fs::read(&out_wasm).map_err(|e| {
            CompileError::single(
                "IO_ERROR",
                format!("rustc succeeded but output WASM could not be read: {e}"),
                None,
                None,
                None,
            )
        })?;

        // Lower any residual post-MVP opcodes pulled in from prebuilt `libcore` / `compiler_builtins`
        // (`sign-ext` 0xC0..=0xC4, bulk-memory `memory.copy`/`memory.fill`, DataCount section 12)
        // into strict WebAssembly 1.0 MVP bytecode before Spring `(0, 0)` validation.
        let lowered = lower_rust_wasm_to_strict_mvp(&raw_wasm, diagnostics);
        Ok(lowered)
    }

    fn compile_cpp_cdt(
        &self,
        req: &CompileRequest,
        diagnostics: &mut Vec<CompileDiagnostic>,
    ) -> Result<(Vec<u8>, Option<String>), CompileError> {
        let caps = probe_capabilities();
        let temp_dir = TempDirGuard::create("cppcdt")?;
        let base_name = sanitize_crate_ident(&req.name);
        let src_path = temp_dir.path().join(format!("{base_name}.cpp"));
        let out_wasm = temp_dir.path().join(format!("{base_name}.wasm"));
        let out_abi = temp_dir.path().join(format!("{base_name}.abi"));

        std::fs::write(&src_path, &req.source).map_err(|e| {
            CompileError::single(
                "IO_ERROR",
                format!("failed writing temporary C++ source: {e}"),
                None,
                None,
                None,
            )
        })?;

        if let Some(cdt_bin) = caps.cdt_binary {
            let mut cmd = Command::new(&cdt_bin);
            cmd.arg("-abigen")
                .arg("-O3")
                .arg("-o")
                .arg(&out_wasm)
                .arg(&src_path)
                .current_dir(temp_dir.path());
            return finish_cdt_invocation(
                cmd,
                &cdt_bin,
                &out_wasm,
                &out_abi,
                self.compile_timeout,
                diagnostics,
            );
        }

        if caps.docker_available && docker_image_present(CDT_DOCKER_IMAGE) {
            let mount_arg = format!("{}:/work", temp_dir.path().display());
            let mut cmd = Command::new("docker");
            cmd.arg("run")
                .arg("--rm")
                .arg("-v")
                .arg(mount_arg)
                .arg("-w")
                .arg("/work")
                .arg(CDT_DOCKER_IMAGE)
                .arg("cdt-cpp")
                .arg("-abigen")
                .arg("-O3")
                .arg("-o")
                .arg(format!("/work/{base_name}.wasm"))
                .arg(format!("/work/{base_name}.cpp"));
            return finish_cdt_invocation(
                cmd,
                "docker(cdt-cpp)",
                &out_wasm,
                &out_abi,
                self.compile_timeout,
                diagnostics,
            );
        }

        let hint = if caps.docker_available {
            format!(
                "Neither `cdt-cpp`/`eosio-cpp` nor the local Docker image `{CDT_DOCKER_IMAGE}` is installed. Run `docker pull {CDT_DOCKER_IMAGE}`, install Antelope CDT (https://github.com/AntelopeIO/cdt), or use the built-in zero-dependency `rust` or `wat` frontend."
            )
        } else {
            "Antelope C++ CDT (`cdt-cpp` / `eosio-cpp`) and Docker are not installed on this host. Install Antelope CDT (https://github.com/AntelopeIO/cdt) or Docker (`docker pull ghcr.io/antelopeio/cdt:latest`), or use the built-in zero-dependency `rust` or `wat` frontend.".to_owned()
        };

        Err(CompileError::single(
            "CDT_NOT_INSTALLED",
            "C++ CDT compiler (`cdt-cpp` / `eosio-cpp`) is not available on this machine",
            None,
            None,
            Some(hint),
        ))
    }
}

/// Builds a `--emit KIND=PATH` value.
fn emit_path_arg(kind: &str, path: &Path) -> std::ffi::OsString {
    let mut arg = std::ffi::OsString::from(format!("{kind}="));
    arg.push(path.as_os_str());
    arg
}

/// Virtual path `rustc` reports instead of the host temp workspace (see `--remap-path-prefix`).
/// It reuses the workspace's unique directory name, so it cannot collide with a real host path
/// a source might try to read.
fn virtual_workspace_root(workspace: &Path) -> String {
    let name = workspace
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "antelope-pg-workspace".to_owned());
    format!("/{name}")
}

/// Builds a `--remap-path-prefix=FROM=TO` argument.
fn remap_path_prefix_arg(from: &Path, to: &str) -> std::ffi::OsString {
    let mut arg = std::ffi::OsString::from("--remap-path-prefix=");
    arg.push(from.as_os_str());
    arg.push(format!("={to}"));
    arg
}

/// Returns `true` if any span in `rustc`'s JSON diagnostics names a file that is neither under
/// one of `allowed_roots` nor part of the Rust toolchain's own sources. Every `file_name` key at
/// any depth is inspected (primary spans, children, macro expansion backtraces).
fn rustc_diagnostics_reference_outside_files(stderr: &str, allowed_roots: &[String]) -> bool {
    fn collect_file_names<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>) {
        match v {
            serde_json::Value::Object(map) => {
                for (k, child) in map {
                    if k == "file_name"
                        && let Some(name) = child.as_str()
                    {
                        out.push(name);
                    }
                    collect_file_names(child, out);
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    collect_file_names(child, out);
                }
            }
            _ => {}
        }
    }

    let roots: Vec<String> = allowed_roots
        .iter()
        .map(|r| format!("{}/", normalize_dep_path(r).trim_end_matches('/')))
        .collect();
    let is_allowed = |name: &str| {
        if name.starts_with('<') {
            // Virtual sources such as `<anon>` or built-in macro expansions.
            return true;
        }
        let norm = normalize_dep_path(name);
        if norm.split('/').any(|seg| seg == "..") {
            return false;
        }
        roots.iter().any(|r| norm.starts_with(r.as_str()))
            // The toolchain's standard library, either remapped or via the `rust-src` component.
            || norm.starts_with("/rustc/")
            || norm.contains("/lib/rustlib/src/rust/")
    };

    for line in stderr.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
            continue;
        };
        let mut names = Vec::new();
        collect_file_names(&value, &mut names);
        if names.iter().any(|n| !is_allowed(n)) {
            return true;
        }
    }
    false
}

/// Normalises a path string for prefix comparison (separators, and case on Windows).
fn normalize_dep_path(raw: &str) -> String {
    let unified = raw.replace('\\', "/");
    if cfg!(windows) {
        unified.to_ascii_lowercase()
    } else {
        unified
    }
}

/// Collects the dependency paths and tracked environment variables from a rustc dep-info file.
fn parse_rust_dep_info(text: &str) -> (Vec<String>, Vec<String>) {
    let mut deps = Vec::new();
    let mut env_deps = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(var) = line.strip_prefix("# env-dep:") {
            env_deps.push(var.to_owned());
        } else if line.starts_with('#') || line.is_empty() {
            continue;
        } else if let Some(dep) = line.strip_suffix(':') {
            // rustc emits one phony `path:` rule per dependency; spaces are escaped as `\ `.
            deps.push(dep.replace("\\ ", " "));
        }
    }
    (deps, env_deps)
}

/// Rejects a Rust build whose dep-info shows reads outside `workspace` or tracked env vars.
fn verify_rust_dep_info(dep_info: &Path, workspace: &Path) -> Result<(), CompileError> {
    let violation = |message: String| {
        CompileError::single(
            "SOURCE_POLICY_VIOLATION",
            message,
            None,
            None,
            Some(SOURCE_POLICY_HINT.to_owned()),
        )
    };
    let text = std::fs::read_to_string(dep_info).map_err(|e| {
        violation(format!(
            "rustc did not produce readable dep-info, so file access cannot be verified: {e}"
        ))
    })?;
    let (deps, env_deps) = parse_rust_dep_info(&text);
    if let Some(var) = env_deps.first() {
        return Err(violation(format!(
            "contract build read compiler environment variable `{var}`"
        )));
    }
    let root = normalize_dep_path(&workspace.to_string_lossy());
    let root = format!("{}/", root.trim_end_matches('/'));
    if !deps.iter().any(|d| d.ends_with("lib.rs")) {
        return Err(violation(
            "rustc dep-info did not list the contract source, so file access cannot be verified"
                .to_owned(),
        ));
    }
    for dep in &deps {
        let norm = normalize_dep_path(dep);
        let inside = norm
            .strip_prefix(&root)
            .is_some_and(|rel| !rel.split('/').any(|seg| seg == ".."));
        if !inside {
            return Err(violation(
                "contract build read a file outside its temporary workspace".to_owned(),
            ));
        }
    }
    Ok(())
}

fn source_policy_error(v: SourcePolicyViolation) -> CompileError {
    CompileError::single(
        "SOURCE_POLICY_VIOLATION",
        v.message,
        Some(v.line),
        Some(v.column),
        Some(SOURCE_POLICY_HINT.to_owned()),
    )
}

/// Top-level convenience entrypoint compiling or validating a smart contract request
/// using Spring `(0, 0)` consensus defaults.
pub fn compile_contract(req: &CompileRequest) -> Result<CompiledContract, CompileError> {
    ContractCompiler::new().compile(req)
}

/// Probes local toolchain availability for `Rust`, `Wat`, `CppCdt`, and `RawWasm` frontends.
pub fn probe_capabilities() -> CompilerCapabilities {
    let rustc_version = probe_command_first_line("rustc", &["--version"]);
    let rustc_available = rustc_version.is_some();
    let wasm32_target_available = if rustc_available {
        probe_wasm32_target()
    } else {
        false
    };

    let (cdt_binary, cdt_version) =
        if let Some(v) = probe_command_first_line("cdt-cpp", &["--version"]) {
            (Some("cdt-cpp".to_owned()), Some(v))
        } else if let Some(v) = probe_command_first_line("eosio-cpp", &["--version"]) {
            (Some("eosio-cpp".to_owned()), Some(v))
        } else {
            (None, None)
        };
    let cdt_cpp_available = cdt_binary.is_some();
    let docker_available = probe_command_first_line("docker", &["--version"]).is_some();

    CompilerCapabilities {
        rustc_available,
        rustc_version,
        wasm32_target_available,
        rust_frontend_ready: rustc_available && wasm32_target_available,
        wat_frontend_ready: true,
        raw_wasm_frontend_ready: true,
        cdt_cpp_available,
        cdt_binary,
        cdt_version,
        docker_available,
        cpp_cdt_frontend_ready: cdt_cpp_available || docker_available,
    }
}

fn probe_command_first_line(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    let out = run_command_with_timeout(cmd, Duration::from_secs(5)).ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        let err_text = String::from_utf8_lossy(&out.stderr);
        let err_line = err_text.lines().next().unwrap_or("").trim();
        Some(err_line.to_owned())
    } else {
        Some(line.to_owned())
    }
}

fn probe_wasm32_target() -> bool {
    // Primary check: inspect `rustc --print sysroot` for `lib/rustlib/wasm32-unknown-unknown/lib`
    // (works with rustup, distro toolchains, and Nix without requiring `rustup`).
    if let Some(sysroot) = probe_command_first_line("rustc", &["--print", "sysroot"]) {
        let target_lib = PathBuf::from(sysroot)
            .join("lib")
            .join("rustlib")
            .join("wasm32-unknown-unknown")
            .join("lib");
        if target_lib.is_dir() {
            return true;
        }
    }
    // Fallback check: `rustup target list --installed`.
    let mut cmd = Command::new("rustup");
    cmd.args(["target", "list", "--installed"]);
    if let Ok(out) = run_command_with_timeout(cmd, Duration::from_secs(5))
        && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        return stdout.lines().any(|l| l.trim() == "wasm32-unknown-unknown");
    }
    false
}

fn docker_image_present(image: &str) -> bool {
    let mut cmd = Command::new("docker");
    cmd.args(["image", "inspect", image]);
    run_command_with_timeout(cmd, Duration::from_secs(5))
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn finish_cdt_invocation(
    cmd: Command,
    label: &str,
    out_wasm: &Path,
    out_abi: &Path,
    timeout: Duration,
    diagnostics: &mut Vec<CompileDiagnostic>,
) -> Result<(Vec<u8>, Option<String>), CompileError> {
    let output = run_command_with_timeout(cmd, timeout).map_err(|e| {
        CompileError::single(
            "CDT_EXEC_ERROR",
            format!("{label} execution error: {e}"),
            None,
            None,
            None,
        )
    })?;

    let stderr_str = String::from_utf8_lossy(&output.stderr);
    let parsed = parse_clang_diagnostics(&stderr_str);

    if !output.status.success() {
        let mut errs = parsed;
        if errs.is_empty() {
            errs.push(CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "CDT_COMPILE_ERROR".to_owned(),
                message: if stderr_str.trim().is_empty() {
                    format!("{label} failed with status {}", output.status)
                } else {
                    stderr_str.trim().to_owned()
                },
                line: None,
                column: None,
                hint: Some(
                    "Check C++ CDT compiler output and `#include <eosio/eosio.hpp>` usage."
                        .to_owned(),
                ),
            });
        }
        let summary = errs
            .first()
            .map(|d| d.message.clone())
            .unwrap_or_else(|| format!("{label} compilation failed"));
        return Err(CompileError {
            code: "CDT_COMPILE_ERROR".to_owned(),
            message: summary,
            diagnostics: errs,
        });
    }

    diagnostics.extend(parsed);

    let wasm = std::fs::read(out_wasm).map_err(|e| {
        CompileError::single(
            "IO_ERROR",
            format!("{label} succeeded but output WASM could not be read: {e}"),
            None,
            None,
            None,
        )
    })?;
    let abi_json = std::fs::read_to_string(out_abi).ok();
    Ok((wasm, abi_json))
}

// ============================================================================
// Subprocess Runner with Non-Deadlocking Pipe Draining & Hard Timeout
// ============================================================================

struct TimedOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<TimedOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning subprocess: {e}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "compilation timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("failed waiting on compiler subprocess: {e}"));
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    Ok(TimedOutput {
        status,
        stdout,
        stderr,
    })
}

// ============================================================================
// RAII Temporary Directory Guard
// ============================================================================

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(tag: &str) -> Result<Self, CompileError> {
        let pid = std::process::id();
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("antelope-pg-{tag}-{pid}-{seq}"));
        std::fs::create_dir_all(&dir).map_err(|e| {
            CompileError::single(
                "TEMP_DIR_ERROR",
                format!(
                    "failed creating temp compile directory {}: {e}",
                    dir.display()
                ),
                None,
                None,
                None,
            )
        })?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// Raw WASM Decoding & Diagnostic Parsers
// ============================================================================

fn decode_raw_wasm(source: &str) -> Result<Vec<u8>, CompileError> {
    let compact: String = source
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact.is_empty() {
        return Err(CompileError::single(
            "RAW_WASM_EMPTY",
            "raw WASM input is empty",
            None,
            None,
            Some("Provide hex-encoded or base64-encoded WebAssembly binary bytes.".to_owned()),
        ));
    }

    if let Some(hex_part) = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
    {
        return hex::decode(hex_part).map_err(|e| {
            CompileError::single(
                "RAW_WASM_DECODE_ERROR",
                format!("invalid hex WASM payload: {e}"),
                None,
                None,
                Some(
                    "Ensure the `0x`-prefixed string contains even-length hexadecimal digits."
                        .to_owned(),
                ),
            )
        });
    }

    // Standard base64 encoding of `\0asm` begins with `AGFzbQ`.
    if compact.starts_with("AGFzbQ")
        && let Ok(bytes) = BASE64_STANDARD
            .decode(&compact)
            .or_else(|_| STANDARD_NO_PAD.decode(&compact))
    {
        return Ok(bytes);
    }

    // If the entire string is valid even-length hex, decode as hex first (e.g. `0061736d01000000...`).
    if compact.len().is_multiple_of(2)
        && compact.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(bytes) = hex::decode(&compact)
    {
        return Ok(bytes);
    }

    // Otherwise try standard base64 (with or without padding).
    BASE64_STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .map_err(|e| {
            CompileError::single(
                "RAW_WASM_DECODE_ERROR",
                format!("failed decoding raw WASM as hex or base64: {e}"),
                None,
                None,
                Some(
                    "Supply valid base64 (starting with `AGFzbQ...`) or hex (`0061736d...`) WebAssembly binary bytes."
                        .to_owned(),
                ),
            )
        })
}

fn sanitize_crate_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len().max(8));
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert_str(0, "contract_");
    }
    out
}

#[derive(Debug, Deserialize)]
struct RustcJsonMsg {
    #[serde(default)]
    level: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    code: Option<RustcJsonCode>,
    #[serde(default)]
    spans: Vec<RustcJsonSpan>,
    #[serde(default)]
    children: Vec<RustcJsonMsg>,
}

#[derive(Debug, Deserialize)]
struct RustcJsonCode {
    code: String,
}

#[derive(Debug, Deserialize)]
struct RustcJsonSpan {
    #[serde(default)]
    file_name: String,
    #[serde(default)]
    line_start: u32,
    #[serde(default)]
    column_start: u32,
    #[serde(default)]
    is_primary: bool,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    suggested_replacement: Option<String>,
}

fn parse_rustc_json_diagnostics(stderr: &str, header_lines: u32) -> Vec<CompileDiagnostic> {
    let mut out = Vec::new();

    for line in stderr.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<RustcJsonMsg>(trimmed) else {
            continue;
        };

        // Skip summary noise lines emitted after real errors/warnings.
        if msg.message.starts_with("aborting due to")
            || msg
                .message
                .starts_with("For more information about this error")
            || msg
                .message
                .starts_with("Some errors have detailed explanations")
            || msg.message.ends_with("warning emitted")
            || msg.message.ends_with("warnings emitted")
        {
            continue;
        }

        let level = match msg.level.as_str() {
            "error" | "error: internal compiler error" => DiagnosticLevel::Error,
            "warning" => DiagnosticLevel::Warning,
            "note" | "help" => DiagnosticLevel::Info,
            _ => continue,
        };

        // Prefer the primary span inside `lib.rs`, falling back to any primary span or first span.
        let primary_span = msg
            .spans
            .iter()
            .find(|s| s.is_primary && is_user_lib_file(&s.file_name))
            .or_else(|| msg.spans.iter().find(|s| s.is_primary))
            .or_else(|| msg.spans.first());

        let (mapped_line, mapped_col) = match primary_span {
            Some(span) if is_user_lib_file(&span.file_name) => {
                let adj_line = if span.line_start > header_lines {
                    span.line_start - header_lines
                } else {
                    1
                };
                (Some(adj_line), Some(span.column_start))
            }
            Some(span) if span.line_start > 0 => (Some(span.line_start), Some(span.column_start)),
            _ => (None, None),
        };

        // Assemble concise AI-actionable hints from span label + child help/note messages.
        let mut hints = Vec::new();
        if let Some(span) = primary_span
            && let Some(ref lbl) = span.label
            && !lbl.is_empty()
        {
            hints.push(lbl.clone());
        }
        for child in &msg.children {
            if matches!(child.level.as_str(), "help" | "note") && !child.message.is_empty() {
                let mut h = child.message.clone();
                if let Some(rep) = child
                    .spans
                    .iter()
                    .find_map(|s| s.suggested_replacement.as_deref())
                    .filter(|s| !s.is_empty())
                {
                    h.push_str(&format!(" (suggestion: `{rep}`)"));
                }
                hints.push(h);
            }
        }
        let hint = if hints.is_empty() {
            None
        } else {
            Some(hints.join("; "))
        };

        let code = msg.code.map(|c| c.code).unwrap_or_else(|| match level {
            DiagnosticLevel::Error => "RUSTC_ERROR".to_owned(),
            DiagnosticLevel::Warning => "RUSTC_WARNING".to_owned(),
            DiagnosticLevel::Info => "RUSTC_NOTE".to_owned(),
        });

        out.push(CompileDiagnostic {
            level,
            code,
            message: msg.message,
            line: mapped_line,
            column: mapped_col,
            hint,
        });
    }

    out
}

fn is_user_lib_file(file_name: &str) -> bool {
    Path::new(file_name).file_name().and_then(|n| n.to_str()) == Some("lib.rs")
}

fn extract_wat_line_col(err_msg: &str) -> (Option<u32>, Option<u32>) {
    // `wat` errors format locations like `--> <anon>:3:12`
    for line in err_msg.lines() {
        if let Some(after) = line.split("-->").nth(1) {
            let parts: Vec<&str> = after.trim().rsplitn(3, ':').collect();
            if parts.len() >= 2
                && let (Ok(col), Ok(ln)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>())
            {
                return (Some(ln), Some(col));
            }
        }
    }
    (None, None)
}

fn parse_clang_diagnostics(stderr: &str) -> Vec<CompileDiagnostic> {
    let mut out = Vec::new();
    for raw in stderr.lines() {
        let trimmed = raw.trim();
        if let Some(idx) = trimmed.find(": error: ") {
            let loc = &trimmed[..idx];
            let msg = trimmed[idx + ": error: ".len()..].trim();
            let (line, col) = parse_colon_line_col(loc);
            out.push(CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: "CDT_ERROR".to_owned(),
                message: msg.to_owned(),
                line,
                column: col,
                hint: None,
            });
        } else if let Some(idx) = trimmed.find(": warning: ") {
            let loc = &trimmed[..idx];
            let msg = trimmed[idx + ": warning: ".len()..].trim();
            let (line, col) = parse_colon_line_col(loc);
            out.push(CompileDiagnostic {
                level: DiagnosticLevel::Warning,
                code: "CDT_WARNING".to_owned(),
                message: msg.to_owned(),
                line,
                column: col,
                hint: None,
            });
        }
    }
    out
}

fn parse_colon_line_col(loc: &str) -> (Option<u32>, Option<u32>) {
    let parts: Vec<&str> = loc.rsplitn(3, ':').collect();
    if parts.len() >= 2
        && let (Ok(col), Ok(ln)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>())
    {
        return (Some(ln), Some(col));
    }
    (None, None)
}

fn frontend_error_to_diagnostic(err: &FrontendError) -> CompileDiagnostic {
    match err {
        FrontendError::InvalidWasmHeader => CompileDiagnostic {
            level: DiagnosticLevel::Error,
            code: "WASM_INVALID_HEADER".to_owned(),
            message: err.to_string(),
            line: None,
            column: None,
            hint: Some(
                "WebAssembly binaries must start with magic `\\0asm` and version `01 00 00 00`."
                    .to_owned(),
            ),
        },
        FrontendError::ModuleTooLarge { actual, limit } => CompileDiagnostic {
            level: DiagnosticLevel::Error,
            code: "WASM_TOO_LARGE".to_owned(),
            message: format!("WASM binary size {actual} bytes exceeds Spring limit {limit} bytes"),
            line: None,
            column: None,
            hint: Some(
                "Compile with size optimization (`-C opt-level=z -C lto=fat -C strip=symbols`) and remove unused dependencies."
                    .to_owned(),
            ),
        },
        FrontendError::ValidationFailed { reason } => {
            let (code, hint) = classify_wasm_validation_reason(reason);
            CompileDiagnostic {
                level: DiagnosticLevel::Error,
                code: code.to_owned(),
                message: reason.clone(),
                line: None,
                column: None,
                hint: Some(hint.to_owned()),
            }
        }
        other => CompileDiagnostic {
            level: DiagnosticLevel::Error,
            code: "WASM_FRONTEND_ERROR".to_owned(),
            message: other.to_string(),
            line: None,
            column: None,
            hint: Some(
                "Ensure the module conforms to Antelope Spring `(0, 0)` WebAssembly 1.0 MVP rules."
                    .to_owned(),
            ),
        },
    }
}

fn classify_wasm_validation_reason(reason: &str) -> (&'static str, &'static str) {
    if reason.contains("post-MVP") || reason.contains("unsupported or post-MVP") {
        (
            "WASM_POST_MVP_OPCODE",
            "Antelope Spring (0, 0) requires strict WebAssembly 1.0 MVP: disable sign-ext (0xC0..0xC4), bulk-memory (0xFC), nontrapping-fptoint (0xFC), reference-types, multivalue, and SIMD.",
        )
    } else if reason.contains("unknown WebAssembly section id 12") {
        (
            "WASM_POST_MVP_SECTION",
            "Section 12 (DataCount) comes from the post-MVP bulk-memory proposal and is rejected by Spring (0, 0). Compile with `-C target-feature=-bulk-memory`.",
        )
    } else if reason.contains("export `apply") || reason.contains("must export `apply") {
        (
            "WASM_MISSING_APPLY",
            "Every Antelope contract must export `apply(receiver: i64, code: i64, action: i64) -> ()` (e.g. `#[no_mangle] pub extern \"C\" fn apply(receiver: u64, code: u64, action: u64)`).",
        )
    } else if reason.contains("no mapping for imported function")
        || reason.contains("forbidden module")
    {
        (
            "WASM_FORBIDDEN_IMPORT",
            "Contracts may only import whitelisted Spring `env.*` host intrinsics (no WASI, std, or custom host modules).",
        )
    } else if reason.contains("signature mismatch on imported function") {
        (
            "WASM_IMPORT_SIGNATURE_MISMATCH",
            "Imported `env.*` function signature does not match Spring's exact ABI; use the bundled `antelope_sdk` wrappers.",
        )
    } else if reason.contains("max_linear_memory_init") {
        (
            "WASM_DATA_SEGMENT_LIMIT",
            "Active data segments must finish below Spring's `max_linear_memory_init` (65536 bytes). Reduce static `.rodata` or stack size.",
        )
    } else if reason.contains("max_pages") {
        (
            "WASM_MEMORY_PAGES_LIMIT",
            "Initial linear memory pages exceed Spring's `max_pages` limit (528 pages = 33 MiB).",
        )
    } else if reason.contains("max_func_local_bytes") {
        (
            "WASM_FUNC_LOCAL_LIMIT",
            "Single function locals + operand stack exceed Spring's `max_func_local_bytes` (8192 bytes). Avoid huge stack arrays in one function.",
        )
    } else if reason.contains("max_mutable_global_bytes") {
        (
            "WASM_MUTABLE_GLOBALS_LIMIT",
            "Mutable WASM globals exceed Spring's `max_mutable_global_bytes` (1024 bytes).",
        )
    } else if reason.contains("at most one function result")
        || reason.contains("invalid MVP block type")
    {
        (
            "WASM_MULTIVALUE_FORBIDDEN",
            "WebAssembly 1.0 MVP allows at most one function/block result value; disable the `multivalue` target feature.",
        )
    } else {
        (
            "WASM_VALIDATION_FAILED",
            "Inspect the Spring (0, 0) validation message and ensure the contract targets strict WebAssembly 1.0 MVP.",
        )
    }
}

// ============================================================================
// Pure-Rust WASM Binary Import Extractor & Rust Post-Link MVP Lowerer
// ============================================================================

const WASM_HEADER: [u8; 8] = [0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

struct WasmCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WasmCursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_u8(&mut self) -> Result<u8, ()> {
        let b = *self.data.get(self.pos).ok_or(())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ()> {
        let end = self.pos.checked_add(len).ok_or(())?;
        if end > self.data.len() {
            return Err(());
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_varu32(&mut self) -> Result<u32, ()> {
        let mut acc = 0u32;
        for step in 0..5 {
            let b = self.read_u8()?;
            acc |= u32::from(b & 0x7F) << (step * 7);
            if (b & 0x80) == 0 {
                return Ok(acc);
            }
        }
        Err(())
    }

    fn skip_leb(&mut self, max_bytes: usize) -> Result<&'a [u8], ()> {
        let start = self.pos;
        for _ in 0..max_bytes {
            let b = self.read_u8()?;
            if (b & 0x80) == 0 {
                return Ok(&self.data[start..self.pos]);
            }
        }
        Err(())
    }

    fn read_utf8_name(&mut self) -> Result<&'a str, ()> {
        let len = self.read_varu32()? as usize;
        let bytes = self.read_exact(len)?;
        std::str::from_utf8(bytes).map_err(|_| ())
    }
}

fn enc_varu32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn enc_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(id);
    enc_varu32(payload.len() as u32, out);
    out.extend_from_slice(payload);
}

/// Best-effort extraction of sorted, deduplicated imported `env.*` function names from raw WASM.
pub fn extract_wasm_env_imports(wasm: &[u8]) -> Vec<String> {
    if wasm.len() < 8 || wasm[..8] != WASM_HEADER {
        return Vec::new();
    }
    let mut cur = WasmCursor::new(&wasm[8..]);
    let mut imports = BTreeSet::new();

    while !cur.is_eof() {
        let Ok(section_id) = cur.read_u8() else {
            break;
        };
        let Ok(section_len) = cur.read_varu32() else {
            break;
        };
        let Ok(payload) = cur.read_exact(section_len as usize) else {
            break;
        };
        if section_id != 2 {
            continue;
        }
        let mut sc = WasmCursor::new(payload);
        let Ok(count) = sc.read_varu32() else {
            break;
        };
        for _ in 0..count {
            let Ok(mod_name) = sc.read_utf8_name() else {
                break;
            };
            let Ok(field_name) = sc.read_utf8_name() else {
                break;
            };
            let Ok(kind) = sc.read_u8() else {
                break;
            };
            match kind {
                0x00 => {
                    if sc.read_varu32().is_err() {
                        break;
                    }
                    if mod_name == "env" {
                        imports.insert(field_name.to_owned());
                    }
                }
                0x01 => {
                    // table: elem_type + limits
                    if sc.read_u8().is_err() || skip_limits(&mut sc).is_err() {
                        break;
                    }
                }
                0x02 => {
                    // memory: limits
                    if skip_limits(&mut sc).is_err() {
                        break;
                    }
                }
                0x03 => {
                    // global: val_type + mutability
                    if sc.read_u8().is_err() || sc.read_u8().is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        break;
    }

    imports.into_iter().collect()
}

fn skip_limits(cur: &mut WasmCursor<'_>) -> Result<(), ()> {
    let flags = cur.read_varu32()?;
    let _initial = cur.read_varu32()?;
    if (flags & 1) != 0 {
        let _max = cur.read_varu32()?;
    }
    Ok(())
}

/// Pure WebAssembly 1.0 MVP body for `__mvp_mem_copy(dst: i32, src: i32, len: i32) -> ()`.
/// Handles overlapping regions identically to `memory.copy` (forward when `dst < src`, backward
/// when `dst > src`, no-op when `len == 0` or `dst == src`) with zero extra locals.
const MVP_MEM_COPY_BODY: &[u8] = &[
    0x00, // 0 local declaration runs
    0x02, 0x40, // block void
    0x20, 0x02, 0x45, 0x0D, 0x00, // local.get 2; i32.eqz; br_if 0
    0x20, 0x00, 0x20, 0x01, 0x46, 0x0D, 0x00, // local.get 0; local.get 1; i32.eq; br_if 0
    0x20, 0x00, 0x20, 0x01, 0x49, 0x04, 0x40, // local.get 0; local.get 1; i32.lt_u; if void
    0x03, 0x40, // loop void (forward)
    0x20, 0x00, 0x20, 0x01, 0x2D, 0x00, 0x00, 0x3A, 0x00, 0x00, // store8(dst, load8_u(src))
    0x20, 0x00, 0x41, 0x01, 0x6A, 0x21, 0x00, // dst += 1
    0x20, 0x01, 0x41, 0x01, 0x6A, 0x21, 0x01, // src += 1
    0x20, 0x02, 0x41, 0x01, 0x6B, 0x22, 0x02, 0x0D, 0x00, // len -= 1; br_if 0
    0x0B, // end loop
    0x05, // else (backward)
    0x03, 0x40, // loop void
    0x20, 0x02, 0x41, 0x01, 0x6B, 0x21, 0x02, // len -= 1
    0x20, 0x00, 0x20, 0x02, 0x6A, // dst + len
    0x20, 0x01, 0x20, 0x02, 0x6A, // src + len
    0x2D, 0x00, 0x00, 0x3A, 0x00, 0x00, // store8(dst+len, load8_u(src+len))
    0x20, 0x02, 0x0D, 0x00, // br_if 0 (len != 0)
    0x0B, // end loop
    0x0B, // end if
    0x0B, // end block
    0x0B, // end func
];

/// Pure WebAssembly 1.0 MVP body for `__mvp_mem_fill(dst: i32, val: i32, len: i32) -> ()`.
const MVP_MEM_FILL_BODY: &[u8] = &[
    0x00, // 0 local declaration runs
    0x02, 0x40, // block void
    0x20, 0x02, 0x45, 0x0D, 0x00, // local.get 2; i32.eqz; br_if 0
    0x03, 0x40, // loop void
    0x20, 0x00, 0x20, 0x01, 0x3A, 0x00, 0x00, // store8(dst, val)
    0x20, 0x00, 0x41, 0x01, 0x6A, 0x21, 0x00, // dst += 1
    0x20, 0x02, 0x41, 0x01, 0x6B, 0x22, 0x02, 0x0D, 0x00, // len -= 1; br_if 0
    0x0B, // end loop
    0x0B, // end block
    0x0B, // end func
];

#[derive(Default)]
struct LowerStats {
    stripped_custom: usize,
    stripped_datacount: bool,
    lowered_sign_ext: usize,
    lowered_mem_copy: usize,
    lowered_mem_fill: usize,
    canonicalized_call_indirect: usize,
}

impl LowerStats {
    fn any_rewrites(&self) -> bool {
        self.stripped_custom > 0
            || self.stripped_datacount
            || self.lowered_sign_ext > 0
            || self.lowered_mem_copy > 0
            || self.lowered_mem_fill > 0
            || self.canonicalized_call_indirect > 0
    }
}

/// Lowers residual post-MVP constructs that prebuilt `libcore`/`compiler_builtins` rlibs or
/// `rust-lld` may emit (`0xC0..=0xC4` sign-ext, `0xFC 0x0A` `memory.copy`, `0xFC 0x0B`
/// `memory.fill`, padded `call_indirect` table-index LEB128 relocations, custom sections, and
/// Section 12 `DataCount`) into strict WebAssembly 1.0 MVP bytecode.
///
/// Only invoked for `CompilerFrontend::Rust`; `RawWasm` and `Wat` are validated untouched.
/// The lowered bytes are ALWAYS subsequently validated by `antelope-wasm-frontend` Setcode mode.
fn lower_rust_wasm_to_strict_mvp(
    raw_wasm: &[u8],
    diagnostics: &mut Vec<CompileDiagnostic>,
) -> Vec<u8> {
    match try_lower_wasm_to_strict_mvp(raw_wasm) {
        Ok((out, stats)) => {
            if stats.lowered_sign_ext > 0
                || stats.lowered_mem_copy > 0
                || stats.lowered_mem_fill > 0
                || stats.canonicalized_call_indirect > 0
                || stats.stripped_datacount
            {
                diagnostics.push(CompileDiagnostic {
                    level: DiagnosticLevel::Info,
                    code: "RUST_MVP_LOWERING".to_owned(),
                    message: format!(
                        "Lowered rustc/libcore post-MVP ops to strict Spring (0, 0) MVP (sign_ext={}, memory.copy={}, memory.fill={}, call_indirect_canon={}, datacount_stripped={})",
                        stats.lowered_sign_ext,
                        stats.lowered_mem_copy,
                        stats.lowered_mem_fill,
                        stats.canonicalized_call_indirect,
                        stats.stripped_datacount,
                    ),
                    line: None,
                    column: None,
                    hint: None,
                });
            }
            if stats.any_rewrites() {
                out
            } else {
                raw_wasm.to_vec()
            }
        }
        Err(()) => raw_wasm.to_vec(),
    }
}

fn try_lower_wasm_to_strict_mvp(wasm: &[u8]) -> Result<(Vec<u8>, LowerStats), ()> {
    if wasm.len() < 8 || wasm[..8] != WASM_HEADER {
        return Err(());
    }
    let mut cur = WasmCursor::new(&wasm[8..]);
    let mut sections: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut stats = LowerStats::default();

    while !cur.is_eof() {
        let sid = cur.read_u8()?;
        let slen = cur.read_varu32()? as usize;
        let payload = cur.read_exact(slen)?;
        match sid {
            0 => {
                stats.stripped_custom += 1;
            }
            12 => {
                stats.stripped_datacount = true;
            }
            1..=11 => {
                sections.push((sid, payload.to_vec()));
            }
            _ => return Err(()),
        }
    }

    // Count imported functions (Section 2) and defined functions (Section 3).
    let imported_funcs = sections
        .iter()
        .find(|(id, _)| *id == 2)
        .map(|(_, p)| count_imported_funcs(p))
        .transpose()?
        .unwrap_or(0);

    let defined_funcs = sections
        .iter()
        .find(|(id, _)| *id == 3)
        .map(|(_, p)| {
            let mut c = WasmCursor::new(p);
            c.read_varu32()
        })
        .transpose()?
        .unwrap_or(0);

    let base_new_fn_idx = imported_funcs.checked_add(defined_funcs).ok_or(())?;

    // Pass 1 on Section 10: detect whether `memory.copy` and/or `memory.fill` appear.
    let (needs_copy, needs_fill) =
        if let Some((_, code_payload)) = sections.iter().find(|(id, _)| *id == 10) {
            scan_code_section_bulk_mem(code_payload)?
        } else {
            (false, false)
        };

    let copy_fn_idx = needs_copy.then_some(base_new_fn_idx);
    let fill_fn_idx = needs_fill.then_some(base_new_fn_idx + u32::from(needs_copy));

    // If helper functions are needed, find or append `(i32, i32, i32) -> ()` in Section 1,
    // and append the helper type indices to Section 3.
    if needs_copy || needs_fill {
        let helper_type_idx = ensure_mem_helper_type(&mut sections)?;
        append_helper_func_decls(
            &mut sections,
            helper_type_idx,
            usize::from(needs_copy) + usize::from(needs_fill),
        )?;
    }

    // Pass 2 on Section 10: rewrite instructions and append helper bodies at the end.
    if let Some((_, code_payload)) = sections.iter_mut().find(|(id, _)| *id == 10) {
        let rewritten = rewrite_code_section(code_payload, copy_fn_idx, fill_fn_idx, &mut stats)?;
        *code_payload = rewritten;
    }

    // Re-encode sections 1..=11 in ascending order.
    sections.sort_by_key(|(id, _)| *id);
    let mut out = Vec::with_capacity(wasm.len() + 128);
    out.extend_from_slice(&WASM_HEADER);
    for (id, payload) in &sections {
        enc_section(*id, payload, &mut out);
    }
    Ok((out, stats))
}

fn count_imported_funcs(import_payload: &[u8]) -> Result<u32, ()> {
    let mut cur = WasmCursor::new(import_payload);
    let count = cur.read_varu32()?;
    let mut funcs = 0u32;
    for _ in 0..count {
        let _mod = cur.read_utf8_name()?;
        let _field = cur.read_utf8_name()?;
        match cur.read_u8()? {
            0x00 => {
                let _ty = cur.read_varu32()?;
                funcs = funcs.checked_add(1).ok_or(())?;
            }
            0x01 => {
                let _elem = cur.read_u8()?;
                skip_limits(&mut cur)?;
            }
            0x02 => {
                skip_limits(&mut cur)?;
            }
            0x03 => {
                let _vt = cur.read_u8()?;
                let _m = cur.read_u8()?;
            }
            _ => return Err(()),
        }
    }
    Ok(funcs)
}

/// Ensures Section 1 contains `(i32, i32, i32) -> ()` and returns its type index.
fn ensure_mem_helper_type(sections: &mut Vec<(u8, Vec<u8>)>) -> Result<u32, ()> {
    const TARGET_SIG: &[u8] = &[0x60, 0x03, 0x7F, 0x7F, 0x7F, 0x00];

    if let Some((_, type_payload)) = sections.iter_mut().find(|(id, _)| *id == 1) {
        let mut cur = WasmCursor::new(type_payload);
        let count = cur.read_varu32()?;
        let entries_start = cur.pos;
        for idx in 0..count {
            let entry_start = cur.pos;
            let form = cur.read_u8()?;
            if form != 0x60 {
                return Err(());
            }
            let pcount = cur.read_varu32()? as usize;
            let _params = cur.read_exact(pcount)?;
            let rcount = cur.read_varu32()? as usize;
            let _results = cur.read_exact(rcount)?;
            if &type_payload[entry_start..cur.pos] == TARGET_SIG {
                return Ok(idx);
            }
        }
        // Append new type entry at the end without shifting existing type indices.
        let mut rebuilt = Vec::with_capacity(type_payload.len() + TARGET_SIG.len() + 4);
        enc_varu32(count.checked_add(1).ok_or(())?, &mut rebuilt);
        rebuilt.extend_from_slice(&type_payload[entries_start..]);
        rebuilt.extend_from_slice(TARGET_SIG);
        *type_payload = rebuilt;
        Ok(count)
    } else {
        let mut payload = Vec::with_capacity(TARGET_SIG.len() + 1);
        enc_varu32(1, &mut payload);
        payload.extend_from_slice(TARGET_SIG);
        sections.push((1, payload));
        Ok(0)
    }
}

fn append_helper_func_decls(
    sections: &mut [(u8, Vec<u8>)],
    helper_type_idx: u32,
    extra_count: usize,
) -> Result<(), ()> {
    if let Some((_, func_payload)) = sections.iter_mut().find(|(id, _)| *id == 3) {
        let mut cur = WasmCursor::new(func_payload);
        let count = cur.read_varu32()?;
        let tail_start = cur.pos;
        let new_count = count.checked_add(extra_count as u32).ok_or(())?;
        let mut rebuilt = Vec::with_capacity(func_payload.len() + extra_count * 5 + 4);
        enc_varu32(new_count, &mut rebuilt);
        rebuilt.extend_from_slice(&func_payload[tail_start..]);
        for _ in 0..extra_count {
            enc_varu32(helper_type_idx, &mut rebuilt);
        }
        *func_payload = rebuilt;
        Ok(())
    } else {
        Err(())
    }
}

fn scan_code_section_bulk_mem(code_payload: &[u8]) -> Result<(bool, bool), ()> {
    let mut cur = WasmCursor::new(code_payload);
    let count = cur.read_varu32()?;
    let mut needs_copy = false;
    let mut needs_fill = false;
    let mut dummy_stats = LowerStats::default();
    let mut scratch = Vec::new();
    for _ in 0..count {
        let body_len = cur.read_varu32()? as usize;
        let body = cur.read_exact(body_len)?;
        scratch.clear();
        rewrite_func_body(body, Some(0), Some(0), &mut scratch, &mut dummy_stats)?;
    }
    if dummy_stats.lowered_mem_copy > 0 {
        needs_copy = true;
    }
    if dummy_stats.lowered_mem_fill > 0 {
        needs_fill = true;
    }
    Ok((needs_copy, needs_fill))
}

fn rewrite_code_section(
    code_payload: &[u8],
    copy_fn_idx: Option<u32>,
    fill_fn_idx: Option<u32>,
    stats: &mut LowerStats,
) -> Result<Vec<u8>, ()> {
    let mut cur = WasmCursor::new(code_payload);
    let count = cur.read_varu32()?;
    let extra = usize::from(copy_fn_idx.is_some()) + usize::from(fill_fn_idx.is_some());
    let new_count = count.checked_add(extra as u32).ok_or(())?;

    let mut out = Vec::with_capacity(code_payload.len() + 192);
    enc_varu32(new_count, &mut out);

    let mut body_buf = Vec::new();
    for _ in 0..count {
        let body_len = cur.read_varu32()? as usize;
        let body = cur.read_exact(body_len)?;
        body_buf.clear();
        rewrite_func_body(body, copy_fn_idx, fill_fn_idx, &mut body_buf, stats)?;
        enc_varu32(body_buf.len() as u32, &mut out);
        out.extend_from_slice(&body_buf);
    }

    if copy_fn_idx.is_some() {
        enc_varu32(MVP_MEM_COPY_BODY.len() as u32, &mut out);
        out.extend_from_slice(MVP_MEM_COPY_BODY);
    }
    if fill_fn_idx.is_some() {
        enc_varu32(MVP_MEM_FILL_BODY.len() as u32, &mut out);
        out.extend_from_slice(MVP_MEM_FILL_BODY);
    }

    Ok(out)
}

fn rewrite_func_body(
    body: &[u8],
    copy_fn_idx: Option<u32>,
    fill_fn_idx: Option<u32>,
    out: &mut Vec<u8>,
    stats: &mut LowerStats,
) -> Result<(), ()> {
    let mut cur = WasmCursor::new(body);

    // Copy local declarations verbatim.
    let locals_start = cur.pos;
    let run_count = cur.read_varu32()?;
    for _ in 0..run_count {
        let _cnt = cur.read_varu32()?;
        let _val_ty = cur.read_u8()?;
    }
    out.extend_from_slice(&body[locals_start..cur.pos]);

    while !cur.is_eof() {
        let op = cur.read_u8()?;
        match op {
            // 0-immediate control/parametric/numeric MVP opcodes
            0x00 | 0x01 | 0x05 | 0x0B | 0x0F | 0x1A | 0x1B | 0x45..=0xBF => {
                out.push(op);
            }
            // Structured control blocks with single-byte MVP blocktype
            0x02..=0x04 => {
                let bt = cur.read_u8()?;
                if !matches!(bt, 0x40 | 0x7F | 0x7E | 0x7D | 0x7C) {
                    return Err(());
                }
                out.push(op);
                out.push(bt);
            }
            // Single varu32 immediate
            0x0C | 0x0D | 0x10 | 0x20..=0x24 => {
                let imm = cur.skip_leb(5)?;
                out.push(op);
                out.extend_from_slice(imm);
            }
            // br_table
            0x0E => {
                let start = cur.pos;
                let count = cur.read_varu32()?;
                for _ in 0..count {
                    let _t = cur.read_varu32()?;
                }
                let _default = cur.read_varu32()?;
                out.push(op);
                out.extend_from_slice(&body[start..cur.pos]);
            }
            // call_indirect: type_idx (varu32) + table_idx (varu32 -> canonical MVP single 0x00 byte)
            // Note: `rust-lld` emits 5-byte padded LEB128 (`80 80 80 80 00`) for relocated table 0,
            // whereas strict WebAssembly 1.0 MVP requires a single `0x00` reserved byte.
            0x11 => {
                let ty_idx = cur.read_varu32()?;
                let tbl_start = cur.pos;
                let tbl_idx = cur.read_varu32()?;
                if tbl_idx != 0 {
                    return Err(());
                }
                if cur.pos - tbl_start > 1 {
                    stats.canonicalized_call_indirect += 1;
                }
                out.push(op);
                enc_varu32(ty_idx, out);
                out.push(0x00);
            }
            // Memory loads/stores: align (varu32) + offset (varu32)
            0x28..=0x3E => {
                let start = cur.pos;
                let _align = cur.read_varu32()?;
                let _offset = cur.read_varu32()?;
                out.push(op);
                out.extend_from_slice(&body[start..cur.pos]);
            }
            // memory.size / memory.grow: reserved memory index byte (canonicalize padded 0 -> 0x00)
            0x3F | 0x40 => {
                let mem = cur.read_varu32()?;
                if mem != 0 {
                    return Err(());
                }
                out.push(op);
                out.push(0x00);
            }
            // i32.const
            0x41 => {
                let imm = cur.skip_leb(5)?;
                out.push(op);
                out.extend_from_slice(imm);
            }
            // i64.const
            0x42 => {
                let imm = cur.skip_leb(10)?;
                out.push(op);
                out.extend_from_slice(imm);
            }
            // f32.const
            0x43 => {
                let raw = cur.read_exact(4)?;
                out.push(op);
                out.extend_from_slice(raw);
            }
            // f64.const
            0x44 => {
                let raw = cur.read_exact(8)?;
                out.push(op);
                out.extend_from_slice(raw);
            }
            // Sign-extension opcodes (0xC0..=0xC4) lowered to exact 4-instruction MVP shifts
            0xC0 => {
                // i32.extend8_s -> i32.const 24; i32.shl; i32.const 24; i32.shr_s
                out.extend_from_slice(&[0x41, 24, 0x74, 0x41, 24, 0x75]);
                stats.lowered_sign_ext += 1;
            }
            0xC1 => {
                // i32.extend16_s -> i32.const 16; i32.shl; i32.const 16; i32.shr_s
                out.extend_from_slice(&[0x41, 16, 0x74, 0x41, 16, 0x75]);
                stats.lowered_sign_ext += 1;
            }
            0xC2 => {
                // i64.extend8_s -> i64.const 56; i64.shl; i64.const 56; i64.shr_s
                out.extend_from_slice(&[0x42, 56, 0x86, 0x42, 56, 0x87]);
                stats.lowered_sign_ext += 1;
            }
            0xC3 => {
                // i64.extend16_s -> i64.const 48; i64.shl; i64.const 48; i64.shr_s
                out.extend_from_slice(&[0x42, 48, 0x86, 0x42, 48, 0x87]);
                stats.lowered_sign_ext += 1;
            }
            0xC4 => {
                // i64.extend32_s -> i64.const 32; i64.shl; i64.const 32; i64.shr_s
                out.extend_from_slice(&[0x42, 32, 0x86, 0x42, 32, 0x87]);
                stats.lowered_sign_ext += 1;
            }
            // Bulk-memory prefix (0xFC): lower memory.copy (10) & memory.fill (11)
            0xFC => {
                let sub = cur.read_varu32()?;
                match sub {
                    10 => {
                        let dst_mem = cur.read_varu32()?;
                        let src_mem = cur.read_varu32()?;
                        if dst_mem != 0 || src_mem != 0 {
                            return Err(());
                        }
                        let fn_idx = copy_fn_idx.ok_or(())?;
                        out.push(0x10);
                        enc_varu32(fn_idx, out);
                        stats.lowered_mem_copy += 1;
                    }
                    11 => {
                        let dst_mem = cur.read_varu32()?;
                        if dst_mem != 0 {
                            return Err(());
                        }
                        let fn_idx = fill_fn_idx.ok_or(())?;
                        out.push(0x10);
                        enc_varu32(fn_idx, out);
                        stats.lowered_mem_fill += 1;
                    }
                    _ => return Err(()),
                }
            }
            // Any other post-MVP opcode cannot be lowered — let Spring validator reject it.
            _ => return Err(()),
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_dep_info(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("contract.d");
        std::fs::write(&p, body).expect("write dep-info");
        p
    }

    #[test]
    fn prr_085_dep_info_accepts_workspace_only_reads() {
        let ws = tempfile::tempdir().expect("tempdir");
        let root = ws.path().display().to_string();
        let d = write_dep_info(
            ws.path(),
            &format!(
                "{root}/contract.d: {root}/lib.rs {root}/antelope_sdk.rs\n\n{root}/lib.rs:\n{root}/antelope_sdk.rs:\n"
            ),
        );
        verify_rust_dep_info(&d, ws.path()).expect("workspace-only reads must pass");
    }

    #[test]
    fn prr_085_dep_info_rejects_outside_reads_and_env() {
        let ws = tempfile::tempdir().expect("tempdir");
        let root = ws.path().display().to_string();
        for extra in [
            "/etc/hostname:\n".to_owned(),
            format!("{root}/../outside.txt:\n"),
            "# env-dep:HOME\n".to_owned(),
        ] {
            let d = write_dep_info(ws.path(), &format!("{root}/lib.rs:\n{extra}"));
            let err = verify_rust_dep_info(&d, ws.path()).expect_err("must reject");
            assert_eq!(err.code, "SOURCE_POLICY_VIOLATION", "{extra}");
        }
        // Missing or unrecognised dep-info fails closed.
        let missing = ws.path().join("missing.d");
        assert!(verify_rust_dep_info(&missing, ws.path()).is_err());
        let empty = write_dep_info(ws.path(), "");
        assert!(verify_rust_dep_info(&empty, ws.path()).is_err());
    }

    #[test]
    fn prr_085_failed_build_diagnostics_outside_workspace_are_detected() {
        let roots = [
            "/tmp/antelope-pg-rust-1-2".to_owned(),
            "/antelope-pg-rust-1-2".to_owned(),
        ];
        let line = |file: &str| {
            format!(
                "{{\"message\":\"m\",\"level\":\"error\",\"spans\":[{{\"file_name\":\"/antelope-pg-rust-1-2/lib.rs\"}}],\"children\":[{{\"spans\":[{{\"file_name\":\"{file}\",\"expansion\":null}}]}}]}}"
            )
        };
        for inside in [
            "/tmp/antelope-pg-rust-1-2/lib.rs",
            "/antelope-pg-rust-1-2\\\\antelope_sdk.rs",
            "/rustc/0123abcd/library/core\\\\src\\\\panic.rs",
            "/home/u/.rustup/toolchains/stable/lib/rustlib/src/rust/library/core/src/fmt/mod.rs",
            "<anon>",
        ] {
            assert!(
                !rustc_diagnostics_reference_outside_files(&line(inside), &roots),
                "{inside}"
            );
        }
        for outside in [
            "/etc/hostname",
            "secret.txt",
            "/tmp/antelope-pg-rust-1-2/../secret.txt",
            "/rustc/../etc/hostname",
            "/tmp/antelope-pg-rust-1-20/lib.rs",
        ] {
            assert!(
                rustc_diagnostics_reference_outside_files(&line(outside), &roots),
                "{outside}"
            );
        }
        // Nested macro-expansion spans are inspected too.
        let nested = "{\"spans\":[{\"file_name\":\"/antelope-pg-rust-1-2/lib.rs\",\"expansion\":{\"def_site_span\":{\"file_name\":\"/etc/hostname\"}}}]}";
        assert!(rustc_diagnostics_reference_outside_files(nested, &roots));
        assert!(!rustc_diagnostics_reference_outside_files(
            "plain text",
            &roots
        ));
    }

    #[test]
    fn prr_085_remap_hides_host_workspace_path() {
        let ws = Path::new("/tmp/antelope-pg-rust-7-9");
        assert_eq!(virtual_workspace_root(ws), "/antelope-pg-rust-7-9");
        assert_eq!(
            remap_path_prefix_arg(ws, "/antelope-pg-rust-7-9"),
            std::ffi::OsString::from(
                "--remap-path-prefix=/tmp/antelope-pg-rust-7-9=/antelope-pg-rust-7-9"
            )
        );
    }

    /// Runs `compile_rust` directly, bypassing the lexical policy, to exercise the second layer.
    fn compile_rust_unchecked(source: String) -> Option<Result<Vec<u8>, CompileError>> {
        if !probe_capabilities().rust_frontend_ready {
            eprintln!("skipping: rustc with wasm32-unknown-unknown is not available");
            return None;
        }
        let req = CompileRequest {
            name: "layer2".to_owned(),
            frontend: CompilerFrontend::Rust,
            source,
            abi_json: None,
        };
        Some(ContractCompiler::new().compile_rust(&req, &mut Vec::new()))
    }

    #[test]
    fn prr_085_failed_rust_build_withholds_diagnostics_quoting_host_files() {
        let outside = tempfile::tempdir().expect("tempdir");
        let secret_path = outside.path().join("secret.txt");
        std::fs::write(&secret_path, "PRR085_SECRET_MARKER one two\n").expect("write secret");
        let secret = secret_path.display().to_string().replace('\\', "/");
        for source in [
            // Parse failure inside the outside file: caught via diagnostic spans.
            format!("#[path = \"{secret}\"] mod m;"),
            // Const-eval panic quoting the file from a lib.rs span: caught via dep-info.
            format!("const _: () = core::panic!(include_str!(\"{secret}\"));"),
        ] {
            let Some(result) = compile_rust_unchecked(source.clone()) else {
                return;
            };
            let err = result.expect_err("build must fail");
            assert_eq!(err.code, "SOURCE_POLICY_VIOLATION", "{source}: {err:?}");
            let rendered = format!("{err:?}");
            assert!(!rendered.contains("PRR085_SECRET_MARKER"), "{rendered}");
        }
    }

    #[test]
    fn prr_085_rust_build_does_not_embed_host_temp_path() {
        let source = "#[no_mangle]\npub extern \"C\" fn apply(receiver: u64, _code: u64, _action: u64) {\n    check(receiver != 0, file!());\n}\n";
        let Some(result) = compile_rust_unchecked(source.to_owned()) else {
            return;
        };
        let wasm = result.expect("contract must compile");
        let haystack = String::from_utf8_lossy(&wasm);
        let tmp = std::env::temp_dir().display().to_string();
        let tmp = tmp.trim_end_matches(['/', '\\']);
        assert!(!haystack.contains(tmp), "WASM embeds the host temp path");
        assert!(
            haystack.contains("/antelope-pg-rust-"),
            "file!() must use the virtual root"
        );
    }

    #[test]
    fn prr_085_compile_rejects_policy_violations_before_toolchain() {
        let compiler = ContractCompiler::new();
        for (frontend, source) in [
            (
                CompilerFrontend::Rust,
                "static S: &[u8] = include_bytes!(\"/x\");",
            ),
            (CompilerFrontend::CppCdt, "#include \"/x\"\n"),
        ] {
            let err = compiler
                .compile(&CompileRequest {
                    name: "leak".to_owned(),
                    frontend,
                    source: source.to_owned(),
                    abi_json: None,
                })
                .expect_err("must reject");
            assert_eq!(err.code, "SOURCE_POLICY_VIOLATION");
            assert_eq!(err.diagnostics[0].line, Some(1));
        }
    }
}

//! Unified CLI entrypoint for `antelope-playground`:
//! - `serve`: launches the pure-Rust HTTP/SSE API + embedded Mission-Control WebUI
//! - `mcp`: launches the stdio JSON-RPC 2.0 MCP server (optionally paired with live `--ui-listen` WebUI)
//! - `compile`: compiles & Spring-MVP-validates Rust, WAT, C++ CDT, or raw WASM contracts
//! - `demo`: runs the live Vault Security Audit showcase (vulnerable exploit caught -> patched verified)

use std::net::SocketAddr;
use std::path::PathBuf;

use antelope_playground::compiler::ContractCompiler;
use antelope_playground::mcp::McpServer;
use antelope_playground::sandbox::SandboxConfig;
use antelope_playground::server::{
    API_TOKEN_HEADER, CompileResponse, DEFAULT_LISTEN_ADDR, PlaygroundHub, PlaygroundServer,
    PlaygroundServerConfig, PlaygroundServerHandle, parse_execution_tier, parse_frontend,
};
use antelope_playground::types::{CompileRequest, CompilerFrontend};
use anyhow::{Context, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "antelope-playground",
    version,
    about = "AI-native deterministic Antelope Savanna smart contract studio (MCP, HTTP/SSE WebUI, multi-frontend compiler, & invariant fuzzer)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// HTTP access-control options shared by `serve` and `mcp --ui-listen`.
#[derive(Debug, Clone, clap::Args)]
struct HttpAccessArgs {
    /// Extra `Host` header value to accept besides localhost/127.0.0.1/[::1] (repeatable, or
    /// comma-separated in the env var). Needed only when reaching the WebUI through another name.
    #[arg(
        long = "allow-host",
        value_name = "HOST[:PORT]",
        env = "ANTELOPE_PLAYGROUND_ALLOW_HOSTS",
        value_delimiter = ','
    )]
    allow_hosts: Vec<String>,
    /// Fixed API session token for scripted clients (min 32 chars of [A-Za-z0-9._~-]).
    /// Defaults to a fresh random token per process. Prefer setting the
    /// `ANTELOPE_PLAYGROUND_API_TOKEN` environment variable: command-line arguments are visible
    /// to other local users in the process list.
    #[arg(
        long,
        value_name = "TOKEN",
        env = "ANTELOPE_PLAYGROUND_API_TOKEN",
        hide_env_values = true
    )]
    api_token: Option<String>,
}

impl HttpAccessArgs {
    fn server_config(&self, listen: SocketAddr) -> PlaygroundServerConfig {
        let mut cfg = PlaygroundServerConfig::new(listen);
        cfg.allowed_hosts.clone_from(&self.allow_hosts);
        cfg.session_token.clone_from(&self.api_token);
        cfg
    }
}

/// Human-readable startup notes for the HTTP server (token + loopback warning).
fn http_startup_notes(handle: &PlaygroundServerHandle) -> Vec<String> {
    let mut notes = vec![format!(
        "  API session token (send as `{API_TOKEN_HEADER}` on POST /api/*; the WebUI embeds it): {}",
        handle.session_token()
    )];
    if !handle.local_addr().ip().is_loopback() {
        notes.push(format!(
            "  WARNING: listening on non-loopback address {}; anyone who can reach it and learns the token can run the compiler on this machine.",
            handle.local_addr()
        ));
    }
    notes
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the HTTP/SSE API and embedded Human Mission-Control WebUI.
    Serve {
        /// Local TCP listen address (loopback recommended).
        #[arg(long, default_value_t = DEFAULT_LISTEN_ADDR, env = "ANTELOPE_PLAYGROUND_LISTEN")]
        listen: SocketAddr,
        /// WASM execution tier (`winch`, `wasmi`, or `lockstep`).
        #[arg(long, default_value = "winch", env = "ANTELOPE_PLAYGROUND_ENGINE")]
        engine: String,
        /// Synthetic chain block interval in milliseconds (`500` or `200`).
        #[arg(long, default_value_t = 500)]
        block_interval_ms: u64,
        #[command(flatten)]
        access: HttpAccessArgs,
    },
    /// Start the stdio JSON-RPC 2.0 MCP server for AI coding agents.
    Mcp {
        /// WASM execution tier (`winch`, `wasmi`, or `lockstep`).
        #[arg(long, default_value = "winch", env = "ANTELOPE_PLAYGROUND_ENGINE")]
        engine: String,
        /// Optional loopback HTTP/SSE Mission-Control WebUI listener sharing live sandbox state
        /// (e.g. `--ui-listen 127.0.0.1:8787`).
        #[arg(long, env = "ANTELOPE_PLAYGROUND_UI_LISTEN")]
        ui_listen: Option<SocketAddr>,
        /// Synthetic chain block interval in milliseconds (`500` or `200`).
        #[arg(long, default_value_t = 500)]
        block_interval_ms: u64,
        #[command(flatten)]
        access: HttpAccessArgs,
    },
    /// Compile and validate a smart contract against Spring (0, 0) WebAssembly 1.0 MVP rules.
    Compile {
        /// Compiler frontend (`rust`, `wat`, `cpp-cdt`, or `raw-wasm`).
        #[arg(long, value_name = "FRONTEND")]
        frontend: String,
        /// Path to the input contract source or binary `.wasm` file.
        #[arg(long, value_name = "FILE")]
        input: PathBuf,
        /// Optional explicit Antelope ABI JSON file (`eosio::abi/1.2`).
        #[arg(long, value_name = "FILE")]
        abi: Option<PathBuf>,
        /// Optional output path to write the validated `.wasm` binary bytes.
        #[arg(long, value_name = "PATH")]
        out_wasm: Option<PathBuf>,
        /// Emit machine-readable JSON compilation output instead of human text.
        #[arg(long)]
        json: bool,
    },
    /// Run the live Vault Security Audit showcase:
    /// compiles vulnerable `vault_audit_rs`, catches unauthorized withdraw via `InvariantFuzzer`,
    /// then compiles the patched build and proves 100% invariant pass.
    Demo {
        /// WASM execution tier (`winch`, `wasmi`, or `lockstep`).
        #[arg(long, default_value = "winch")]
        engine: String,
        /// Emit machine-readable JSON report instead of human narrative.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    // Windows defaults the process main thread stack to 1 MiB, which unoptimized debug frames of
    // `SavannaChainController` + Wasmtime Winch can exceed when polled directly by `#[tokio::main]`.
    // Executing on an 8 MiB multi-thread worker guarantees headroom across all platforms.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .context("failed constructing Tokio runtime")?;
    let handle = rt.spawn(async move { run_cli(cli).await });
    rt.block_on(handle).context("CLI task panicked")?
}

async fn run_cli(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Serve {
            listen,
            engine,
            block_interval_ms,
            access,
        } => cmd_serve(listen, &engine, block_interval_ms, &access).await,
        Commands::Mcp {
            engine,
            ui_listen,
            block_interval_ms,
            access,
        } => cmd_mcp(&engine, ui_listen, block_interval_ms, &access).await,
        Commands::Compile {
            frontend,
            input,
            abi,
            out_wasm,
            json,
        } => cmd_compile(&frontend, input, abi, out_wasm, json),
        Commands::Demo { engine, json } => cmd_demo(&engine, json).await,
    }
}

async fn cmd_serve(
    listen: SocketAddr,
    engine: &str,
    block_interval_ms: u64,
    access: &HttpAccessArgs,
) -> Result<()> {
    let tier = parse_execution_tier(engine)?;
    let hub = PlaygroundHub::new(SandboxConfig {
        block_interval_ms: block_interval_ms.clamp(50, 10_000),
        execution_tier: tier,
        ..SandboxConfig::default()
    })?;
    let status = hub.status().await?;
    let handle = PlaygroundServer::bind(access.server_config(listen), hub).await?;
    let bound = handle.local_addr();

    println!("antelope-playground Mission-Control WebUI listening on http://{bound}");
    println!(
        "  engine={}  block_interval={}ms  head=#{}  rust_wasm32={}  wat=ready",
        status.sandbox.engine,
        status.sandbox.block_interval_ms,
        status.sandbox.head_block_num,
        if status.capabilities.rust_frontend_ready {
            "ready"
        } else {
            "missing"
        }
    );
    for note in http_startup_notes(&handle) {
        println!("{note}");
    }
    println!("  Press Ctrl+C to stop.");

    tokio::signal::ctrl_c()
        .await
        .context("listening for Ctrl+C")?;
    handle.wait_stopped().await;
    Ok(())
}

async fn cmd_mcp(
    engine: &str,
    ui_listen: Option<SocketAddr>,
    block_interval_ms: u64,
    access: &HttpAccessArgs,
) -> Result<()> {
    let tier = parse_execution_tier(engine)?;
    let hub = PlaygroundHub::new(SandboxConfig {
        block_interval_ms: block_interval_ms.clamp(50, 10_000),
        execution_tier: tier,
        ..SandboxConfig::default()
    })?;

    let ui_handle = if let Some(addr) = ui_listen {
        let h = PlaygroundServer::bind(access.server_config(addr), hub.clone()).await?;
        // CRITICAL: stdout is exclusively owned by JSON-RPC 2.0 MCP frames — log ONLY to stderr.
        eprintln!(
            "antelope-playground live Mission-Control WebUI bound at http://{} (shared with stdio MCP)",
            h.local_addr()
        );
        for note in http_startup_notes(&h) {
            eprintln!("{note}");
        }
        Some(h)
    } else {
        None
    };

    let mcp = McpServer::new(hub);
    let serve_res = mcp.serve_stdio().await;

    if let Some(h) = ui_handle {
        h.wait_stopped().await;
    }
    serve_res
}

fn cmd_compile(
    frontend_raw: &str,
    input: PathBuf,
    abi: Option<PathBuf>,
    out_wasm: Option<PathBuf>,
    json_output: bool,
) -> Result<()> {
    let frontend = parse_frontend(frontend_raw)?;
    let raw_bytes = std::fs::read(&input)
        .with_context(|| format!("failed reading input file {}", input.display()))?;

    let source = if frontend == CompilerFrontend::RawWasm && raw_bytes.starts_with(b"\0asm") {
        BASE64_STANDARD.encode(&raw_bytes)
    } else {
        String::from_utf8(raw_bytes)
            .with_context(|| format!("input file {} is not valid UTF-8", input.display()))?
            .trim_start_matches('\u{feff}')
            .to_owned()
    };

    let abi_json = match abi {
        Some(path) => Some(
            std::fs::read_to_string(&path)
                .with_context(|| format!("failed reading ABI file {}", path.display()))?,
        ),
        None => None,
    };

    let contract_name = input
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("contract")
        .to_owned();

    let compiler = ContractCompiler::new();
    let req = CompileRequest {
        name: contract_name,
        frontend,
        source,
        abi_json,
    };

    match compiler.compile(&req) {
        Ok(compiled) => {
            if let Some(out_path) = &out_wasm {
                if let Some(parent) = out_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).with_context(|| {
                        format!("failed creating output directory {}", parent.display())
                    })?;
                }
                std::fs::write(out_path, &compiled.wasm_bytes).with_context(|| {
                    format!("failed writing WASM output {}", out_path.display())
                })?;
            }

            if json_output {
                let wire = CompileResponse::from_compiled(&compiled);
                println!("{}", serde_json::to_string_pretty(&wire)?);
            } else {
                println!(
                    "Compiled '{}' ({:?}) in {} ms",
                    compiled.name, compiled.frontend, compiled.compile_ms
                );
                println!("  wasm_bytes : {}", compiled.wasm_bytes.len());
                println!("  code_hash  : {}", compiled.code_hash_hex);
                println!(
                    "  spring_mvp : {}",
                    if compiled.mvp_valid { "PASS" } else { "FAIL" }
                );
                println!("  abi_bytes  : {}", compiled.abi_binary.len());
                println!("  env_imports: {}", compiled.env_imports.join(", "));
                if let Some(out_path) = &out_wasm {
                    println!("  wrote_wasm : {}", out_path.display());
                }
                for d in &compiled.diagnostics {
                    println!("  [{:?}] {}: {}", d.level, d.code, d.message);
                    if let Some(h) = &d.hint {
                        println!("    hint: {h}");
                    }
                }
            }

            if !compiled.mvp_valid {
                bail!("Spring (0, 0) WebAssembly 1.0 MVP validation failed");
            }
            Ok(())
        }
        Err(err) => {
            if json_output {
                println!("{}", serde_json::to_string_pretty(&err)?);
            } else {
                eprintln!("Compilation failed [{}]: {}", err.code, err.message);
                for d in &err.diagnostics {
                    let loc = match (d.line, d.column) {
                        (Some(l), Some(c)) => format!(" (line {l}, col {c})"),
                        (Some(l), None) => format!(" (line {l})"),
                        _ => String::new(),
                    };
                    eprintln!("  [{:?}] {}{loc}: {}", d.level, d.code, d.message);
                    if let Some(h) = &d.hint {
                        eprintln!("    hint: {h}");
                    }
                }
            }
            bail!("compilation failed: {}", err.message);
        }
    }
}

async fn cmd_demo(engine: &str, json_output: bool) -> Result<()> {
    let tier = parse_execution_tier(engine)?;
    let hub = PlaygroundHub::new(SandboxConfig {
        execution_tier: tier,
        ..SandboxConfig::default()
    })?;

    let report = hub.run_vault_audit_demo("cli").await?;

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("=== antelope-playground · Live Vault Security Audit Demo ===");
        println!("Frontend : {:?}", report.frontend_used);
        println!(
            "\n[1/2] Vulnerable build compiled in {} ms (code_hash={}...)",
            report.vulnerable_compile_ms,
            &report.vulnerable_code_hash[..16.min(report.vulnerable_code_hash.len())]
        );
        if let Some(cx) = &report.vulnerable_fuzz.counterexample {
            println!(
                "  EXPLOIT CAUGHT at iteration {} (shrunk {} -> {} steps, {} ms):",
                cx.failing_iteration,
                cx.original_sequence_len,
                cx.minimized_sequence_len,
                report.vulnerable_fuzz.elapsed_ms
            );
            println!("  Violation: {}", cx.violation.reason);
            for st in &cx.step_traces {
                let actor = st.request.actor.as_deref().unwrap_or("?");
                let args_str = st
                    .request
                    .args_json
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "{}".to_owned());
                println!(
                    "    Step {}: {}@active -> {}::{} {}",
                    st.step_index + 1,
                    actor,
                    st.request.account,
                    st.request.action,
                    args_str
                );
            }
        } else {
            println!("  WARNING: vulnerable build unexpectedly passed fuzzer!");
        }

        println!(
            "\n[2/2] Patched build compiled in {} ms (code_hash={}...)",
            report.patched_compile_ms,
            &report.patched_code_hash[..16.min(report.patched_code_hash.len())]
        );
        println!(
            "  Deposit tx: {:?} (lockstep_verified={}, {} diffs, {} us)",
            report.deposit_report.status,
            report.deposit_report.lockstep_verified,
            report.deposit_report.state_diffs.len(),
            report.deposit_report.elapsed_us
        );
        println!(
            "  Patched Fuzzer: {} ({} iterations, {} actions, {} ms, seed={})",
            if report.patched_fuzz.passed {
                "PASS (100%)"
            } else {
                "FAIL"
            },
            report.patched_fuzz.iterations_run,
            report.patched_fuzz.total_actions_executed,
            report.patched_fuzz.elapsed_ms,
            report.patched_fuzz.seed
        );
        println!(
            "  Human Approval Gate: queued {} ({:?})",
            report.proposal.id, report.proposal.status
        );
    }

    if report.vulnerable_fuzz.passed {
        bail!("demo invariant error: vulnerable vault failed to trigger exploit");
    }
    if !report.patched_fuzz.passed {
        bail!("demo invariant error: patched vault failed invariant fuzzing");
    }
    Ok(())
}

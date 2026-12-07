//! CLI entrypoint for `antelope-vm-suite`:
//! - `local`: runs all 33 contract cases locally in triple-tier lockstep (`wasmi == Winch == Cranelift`)
//! - `dump`: writes generated `.wasm` and `.abi` artifacts to a directory
//! - `live`: deploys contracts and runs full live differential parity tests against Spring `v1.2.2`

#![forbid(unsafe_code)]

use std::path::PathBuf;

use antelope_vm_suite::abi::{build_peer_abi, build_primary_abi};
use antelope_vm_suite::live_runner::{LiveSuiteConfig, run_live_suite};
use antelope_vm_suite::local_runner::run_local_lockstep_suite;
use antelope_vm_suite::peer::build_peer_wasm;
use antelope_vm_suite::primary::build_primary_wasm;
use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "antelope-vm-suite",
    about = "Pure-Rust Antelope VM differential test suite"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run all 33 VM cases locally in triple-tier lockstep (Wasmi == Winch == Cranelift).
    Local,
    /// Dump generated WebAssembly 1.0 MVP contracts & binary ABIs to disk.
    Dump {
        #[arg(long)]
        out_dir: PathBuf,
    },
    /// Deploy contracts and execute the full live differential VM suite against Spring nodeos.
    Live {
        #[arg(long, default_value = "http://127.0.0.1:18888")]
        local_rpc: String,
        #[arg(long, default_value = "https://api.acc.alcor.exchange")]
        ref_rpc: String,
        #[arg(long, default_value = "https://history.acc.alcor.exchange")]
        hyperion_url: String,
        #[arg(long, default_value = "antrusttest1")]
        primary_account: String,
        #[arg(long, default_value = "antrusttest2")]
        peer_account: String,
        #[arg(long, env = "ANTELOPE_VM_SUITE_KEY_FILE")]
        key_file: String,
        #[arg(long, default_value_t = 120)]
        confirm_timeout_secs: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Local => {
            let cases = run_local_lockstep_suite()?;
            for c in &cases {
                println!("[PASS] {:36} {}", c.name, c.detail);
            }
            println!(
                "\nALL {} LOCAL TRIPLE-TIER LOCKSTEP CASES PASSED (Wasmi == Winch == Cranelift)!",
                cases.len()
            );
        }
        Cmd::Dump { out_dir } => {
            std::fs::create_dir_all(&out_dir)?;
            let pw = build_primary_wasm();
            let pa = build_primary_abi();
            let rw = build_peer_wasm();
            let ra = build_peer_abi();
            std::fs::write(out_dir.join("vmtest_primary.wasm"), &pw)?;
            std::fs::write(out_dir.join("vmtest_primary.abi.bin"), &pa)?;
            std::fs::write(out_dir.join("vmtest_peer.wasm"), &rw)?;
            std::fs::write(out_dir.join("vmtest_peer.abi.bin"), &ra)?;
            println!(
                "Wrote vmtest_primary.wasm ({} B), vmtest_peer.wasm ({} B) into {}",
                pw.len(),
                rw.len(),
                out_dir.display()
            );
        }
        Cmd::Live {
            local_rpc,
            ref_rpc,
            hyperion_url,
            primary_account,
            peer_account,
            key_file,
            confirm_timeout_secs,
        } => {
            let cfg = LiveSuiteConfig {
                local_rpc,
                ref_rpc,
                hyperion_url,
                primary_account,
                peer_account,
                key_file,
                confirm_timeout_secs,
            };
            let records = run_live_suite(&cfg).await?;
            println!(
                "\n=== LIVE DIFFERENTIAL SUMMARY ({} checks PASSED) ===",
                records.len()
            );
            for r in &records {
                let blk = r
                    .block_num
                    .map(|b| format!("#{b}"))
                    .unwrap_or_else(|| "-".into());
                let prod = r.producer.as_deref().unwrap_or("-");
                println!(
                    "[PASS] {:12} {:30} {:>9} {:14} {}",
                    r.phase, r.name, blk, prod, r.detail
                );
            }
        }
    }
    Ok(())
}

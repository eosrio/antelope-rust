//! Lightweight standalone `[ha_mesh]` witness daemon (`antelope-node witness`).
//!
//! Runs with **zero** chain state, MDBX, WASM VM, or Antelope P2P footprint (~8 MiB RSS):
//! - Acts as the strict tie-breaking quorum voter (`can_lead == false`) in a 3-node cluster
//!   (`2` producers + `1` witness) so any single producer failure or network partition fails over
//!   automatically with zero split-brain.
//! - Durably mirrors `safety.dat` (`SB-04`) updates on disk and returns them inside vote grants
//!   to newly elected leaders.
//! - Optionally serves a minimal read-only `GET /v1/ha/status` HTTP health endpoint.
//!
//! Zero `unsafe` code throughout.

use std::path::Path;

use antelope_finality::FileSafetyStore;
use anyhow::{Context, Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::service::{HaMeshHandle, HaMeshService, HaRoleEvent};
use super::{HaMeshConfig, HaNodeRole};

/// Runs the standalone lightweight witness daemon until `SIGINT` / `SIGTERM`.
pub async fn run_witness_daemon(
    mut config: HaMeshConfig,
    http_status_listen: Option<String>,
) -> Result<()> {
    config.enabled = true;
    config.role = HaNodeRole::Witness;
    config.validate()?;

    let mirror_path = config.safety_mirror_file.clone().unwrap_or_else(|| {
        let mut p = config.state_file.clone();
        p.set_file_name("witness_safety.dat");
        p
    });
    if let Some(parent) = mirror_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed creating witness dir '{}'", parent.display()))?;
    }

    let safety_file = if config.allow_non_durable_state {
        FileSafetyStore::open_without_dir_sync_for_dev(&mirror_path)
    } else {
        FileSafetyStore::open(&mirror_path)
    }
    .with_context(|| {
        format!(
            "failed opening witness safety mirror '{}'",
            mirror_path.display()
        )
    })?;

    let (handle, mut role_rx) = HaMeshService::start(config.clone(), safety_file).await?;

    if let Some(ref http_addr) = http_status_listen {
        spawn_witness_status_http(http_addr.clone(), handle.clone()).await?;
    }

    tracing::info!(
        target: "ha_mesh",
        cluster = %config.cluster_id,
        node = %config.node_id,
        listen = %handle.local_addr(),
        quorum = %format!("{}/{}", config.quorum_size(), config.total_nodes()),
        state = %config.state_file.display(),
        mirror = %mirror_path.display(),
        http = ?http_status_listen,
        "WITNESS READY cluster={} node={} listen={} quorum={}/{} state={} mirror={}{}",
        config.cluster_id,
        config.node_id,
        handle.local_addr(),
        config.quorum_size(),
        config.total_nodes(),
        config.state_file.display(),
        mirror_path.display(),
        http_status_listen
            .as_deref()
            .map(|a| format!(" http=http://{a}/v1/ha/status"))
            .unwrap_or_default()
    );

    let event_logger = tokio::spawn(async move {
        while let Some(ev) = role_rx.recv().await {
            match ev {
                HaRoleEvent::SafetyUpdated { fsi_seq } => {
                    tracing::debug!("witness mirrored safety.dat fsi_seq={fsi_seq}");
                }
                HaRoleEvent::SteppedDown { epoch, reason, .. } => {
                    tracing::info!("witness epoch={epoch}: {reason}");
                }
                HaRoleEvent::Promoted { .. } | HaRoleEvent::HandoffDrainRequested { .. } => {}
            }
        }
    });

    tokio::signal::ctrl_c()
        .await
        .context("failed awaiting shutdown signal")?;
    tracing::info!(
        target: "ha_mesh",
        "WITNESS STOP received Ctrl+C; shutting down cleanly..."
    );
    handle.shutdown();
    event_logger.abort();
    Ok(())
}

/// Loads a standalone witness TOML file (accepts either a top-level `[ha_mesh]` table or
/// flat `HaMeshConfig` keys at root).
pub fn load_witness_config_file(path: &Path) -> Result<HaMeshConfig> {
    #[derive(serde::Deserialize)]
    struct Wrapped {
        ha_mesh: HaMeshConfig,
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("failed reading witness config '{}'", path.display()))?;
    if let Ok(wrapped) = toml::from_str::<Wrapped>(&raw) {
        return Ok(wrapped.ha_mesh);
    }
    toml::from_str::<HaMeshConfig>(&raw)
        .with_context(|| format!("failed parsing witness config '{}'", path.display()))
}

async fn spawn_witness_status_http(bind: String, handle: HaMeshHandle) -> Result<()> {
    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("failed binding witness HTTP status endpoint on '{bind}'"))?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                continue;
            };
            let handle = handle.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 1024];
                let Ok(n) = sock.read(&mut req_buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = req_str.lines().next().unwrap_or("");
                let (status, body) = if first_line.starts_with("GET /v1/ha/status")
                    || first_line.starts_with("GET /health")
                {
                    match handle.status().await {
                        Ok(st) => (
                            "200 OK",
                            serde_json::to_string_pretty(&st).unwrap_or_else(|_| "{}".to_owned()),
                        ),
                        Err(e) => ("503 Service Unavailable", format!("{{\"error\":\"{e}\"}}")),
                    }
                } else {
                    ("404 Not Found", "{\"error\":\"not found\"}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Ok(())
}

/// Helper verifying a witness config strictly cannot produce blocks.
pub fn ensure_witness_cannot_lead(cfg: &HaMeshConfig) -> Result<()> {
    if cfg.role != HaNodeRole::Witness {
        bail!("witness daemon requires ha_mesh.role = \"witness\"");
    }
    Ok(())
}

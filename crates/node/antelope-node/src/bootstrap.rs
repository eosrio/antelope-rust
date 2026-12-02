//! Streaming Spring v8 portable snapshot bootstrap loader (`eosio::chain::block_state`).
//!
//! Reads ONLY `chain_snapshot_header` (rejecting v7 and older) and the immediately
//! following `eosio::chain::block_state` (`snapshot_block_state_data_v8`) section via
//! `antelope_snapshot::stream::SnapshotFrameReader`, then delegates decoding directly to
//! `antelope_finality::SavannaBootstrapState::from_snapshot_v8_section_bytes` and
//! `SavannaBlockHeaderState::from_bootstrap`.
//!
//! Supports local `.bin`, `.bin.gz`, `.bin.zst` files AND streaming public `--snapshot-url`
//! HTTP/HTTPS prefix fetches (downloading only the leading `512 KiB` containing Sections #1–#2
//! without materializing multi-gigabyte archives on disk).

use std::path::Path;
use std::time::Duration;

use antelope_finality::{FinalityError, SavannaBlockHeaderState, SavannaBootstrapState};
use antelope_snapshot::stream::SnapshotFrameReader;
use antelope_snapshot::{SnapshotError, SnapshotSection, SnapshotSource, SnapshotVersion};
use reqwest::Client;
use thiserror::Error;

/// Maximum permitted `eosio::chain::block_state` section size (`16 MiB` safety bound).
const MAX_BLOCK_STATE_SECTION_BYTES: usize = 16 * 1024 * 1024;

/// Maximum compressed bytes fetched when streaming only the bootstrap prefix from a public URL.
const URL_BOOTSTRAP_PREFIX_BYTES: usize = 512 * 1024;

/// Errors raised while loading a Savanna v8 bootstrap state from a portable snapshot.
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// Underlying snapshot framing/version error (including explicit v7 rejection).
    #[error("snapshot error: {0}")]
    Snapshot(#[from] SnapshotError),
    /// Savanna finality bootstrap validation failed.
    #[error("finality bootstrap error: {0}")]
    Finality(#[from] FinalityError),
    /// Structural invariant violated in snapshot framing.
    #[error("invalid snapshot block_state: {0}")]
    InvalidState(String),
    /// HTTP streaming error when fetching a remote snapshot prefix.
    #[error("snapshot URL fetch error: {0}")]
    Http(String),
}

/// Decoded Savanna bootstrap bundle produced from a Spring v8 portable snapshot.
#[derive(Debug, Clone)]
pub struct LoadedBootstrap {
    /// Validated snapshot schema version (always [`SnapshotVersion::V8`]).
    pub snapshot_version: SnapshotVersion,
    /// Raw byte length of the `eosio::chain::block_state` section.
    pub section_bytes_len: usize,
    /// Verified initial Savanna light-client block-header state.
    pub state: SavannaBlockHeaderState,
}

/// Extracts the raw `eosio::chain::block_state` section payload from any [`SnapshotSource`]
/// without decompressing subsequent contract state tables.
pub fn extract_block_state_section_bytes(
    source: SnapshotSource<'_>,
) -> Result<(SnapshotVersion, Vec<u8>), BootstrapError> {
    let mut reader = SnapshotFrameReader::open(source, false)?;
    let version = reader.version();

    while let Some(frame) = reader.next_section()? {
        let mut stream = reader.section_stream(&frame);
        if frame.kind == Some(SnapshotSection::BlockState) {
            if frame.rows != 1 {
                return Err(BootstrapError::InvalidState(format!(
                    "expected 1 block_state row, found {}",
                    frame.rows
                )));
            }
            let len = usize::try_from(frame.payload_len).map_err(|_| {
                BootstrapError::InvalidState(format!(
                    "block_state section length {} overflows usize",
                    frame.payload_len
                ))
            })?;
            if len > MAX_BLOCK_STATE_SECTION_BYTES {
                return Err(BootstrapError::InvalidState(format!(
                    "block_state section length {len} exceeds {MAX_BLOCK_STATE_SECTION_BYTES} bytes"
                )));
            }
            let mut payload = vec![0u8; len];
            stream.read_exact(&mut payload, "block_state")?;
            return Ok((version, payload));
        }

        let mut scratch = [0u8; 8192];
        while stream.remaining() > 0 {
            let chunk = usize::try_from(stream.remaining().min(scratch.len() as u64)).unwrap_or(0);
            stream.read_exact(&mut scratch[..chunk], "skip_section")?;
        }
    }

    Err(BootstrapError::Snapshot(SnapshotError::MissingSection(
        SnapshotSection::BlockState.section_name(),
    )))
}

/// Streams a local Spring v8 portable snapshot (`.bin`, `.bin.gz`, or `.bin.zst`) until
/// `eosio::chain::block_state` and constructs a verified [`SavannaBlockHeaderState`].
pub fn load_snapshot_bootstrap(path: &Path) -> Result<LoadedBootstrap, BootstrapError> {
    load_snapshot_bootstrap_from_source(SnapshotSource::Path(path))
}

/// Decodes [`LoadedBootstrap`] from any [`SnapshotSource`] (file path or in-memory bytes).
pub fn load_snapshot_bootstrap_from_source(
    source: SnapshotSource<'_>,
) -> Result<LoadedBootstrap, BootstrapError> {
    let (snapshot_version, payload) = extract_block_state_section_bytes(source)?;
    let section_bytes_len = payload.len();
    let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(&payload)?;
    let state = SavannaBlockHeaderState::from_bootstrap(bootstrap)?;
    Ok(LoadedBootstrap {
        snapshot_version,
        section_bytes_len,
        state,
    })
}

/// Fetches ONLY the leading `512 KiB` prefix of a public HTTP/HTTPS Spring v8 snapshot
/// (`.bin`, `.bin.gz`, `.bin.zst`) via HTTP `Range` request and bootstraps
/// [`SavannaBlockHeaderState`] directly in memory with zero disk writes.
pub async fn load_snapshot_bootstrap_from_url(
    url: &str,
    timeout: Duration,
) -> Result<LoadedBootstrap, BootstrapError> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(BootstrapError::Http(
            "snapshot URL must start with http:// or https://".to_owned(),
        ));
    }

    let client = Client::builder()
        .timeout(timeout)
        .user_agent("antelope-rust-light-client/0.1")
        .build()
        .map_err(|e| BootstrapError::Http(format!("HTTP client init failed: {e}")))?;

    let end_byte = URL_BOOTSTRAP_PREFIX_BYTES - 1;
    let mut resp = client
        .get(url)
        .header(reqwest::header::RANGE, format!("bytes=0-{end_byte}"))
        .send()
        .await
        .map_err(|e| BootstrapError::Http(format!("GET {url} failed: {e}")))?;

    let status = resp.status();
    if !(status.is_success() || status == reqwest::StatusCode::PARTIAL_CONTENT) {
        return Err(BootstrapError::Http(format!(
            "GET {url} returned HTTP {status}"
        )));
    }

    let mut prefix = Vec::with_capacity(URL_BOOTSTRAP_PREFIX_BYTES);
    while prefix.len() < URL_BOOTSTRAP_PREFIX_BYTES {
        match resp
            .chunk()
            .await
            .map_err(|e| BootstrapError::Http(format!("reading prefix from {url}: {e}")))?
        {
            Some(chunk) => {
                let take = chunk.len().min(URL_BOOTSTRAP_PREFIX_BYTES - prefix.len());
                prefix.extend_from_slice(&chunk[..take]);
            }
            None => break,
        }
    }

    load_snapshot_bootstrap_from_source(SnapshotSource::Bytes(&prefix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn decodes_local_real_v8_snapshots_into_savanna_header_state() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let snap_dir = workspace_root.join("data").join("snapshots");
        if !snap_dir.exists() {
            return;
        }
        let entries = std::fs::read_dir(&snap_dir).expect("read data/snapshots");
        let mut decoded_savanna = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("zst") {
                continue;
            }
            match load_snapshot_bootstrap(&path) {
                Ok(loaded) => {
                    assert_eq!(loaded.snapshot_version, SnapshotVersion::V8);
                    assert!(loaded.state.block_num() > 0);
                    assert!(!loaded.state.active_finalizer_policy().finalizers.is_empty());
                    assert!(
                        !loaded
                            .state
                            .active_proposer_policy()
                            .proposer_schedule
                            .producers
                            .is_empty()
                    );
                    decoded_savanna += 1;
                }
                Err(BootstrapError::Finality(FinalityError::InvalidBootstrap { .. })) => {
                    // Legacy-in-v8 snapshot (e.g. proton-testnet): cleanly rejected.
                }
                Err(other) => panic!("unexpected error decoding {}: {other}", path.display()),
            }
        }
        assert!(decoded_savanna >= 1, "expected >= 1 Savanna v8 snapshot");
    }
}

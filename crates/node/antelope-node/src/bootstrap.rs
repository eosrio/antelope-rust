//! Streaming Spring v8 portable snapshot bootstrap loader (`eosio::chain::block_state`).
//!
//! Reads `chain_snapshot_header` (rejecting v7 and older) and `eosio::chain::block_state`
//! (`snapshot_block_state_data_v8`) via `antelope_snapshot::stream::SnapshotFrameReader`,
//! then delegates decoding directly to
//! `antelope_finality::SavannaBootstrapState::from_snapshot_v8_section_bytes` and
//! `SavannaBlockHeaderState::from_bootstrap`.
//!
//! Security hardening:
//! - Rejects plain `http://` snapshot URLs by default (requires `https://`, or explicit
//!   `allow_insecure_http = true` via `--allow-insecure-http`) and blocks HTTPS-to-HTTP
//!   redirect downgrades.
//! - Supports `--snapshot-sha256 <HEX>` cryptographic pinning over the full snapshot stream
//!   before decoding or trusting any bootstrap state.
//! - Verifies `global_property_object.chain_id` against the configured `ChainSpec` whenever
//!   `expected_chain_id` is provided and the section is reachable in the snapshot stream.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use antelope_finality::{FinalityError, SavannaBlockHeaderState, SavannaBootstrapState};
use antelope_primitives::Checksum256;
use antelope_snapshot::stream::SnapshotFrameReader;
use antelope_snapshot::{
    SnapshotError, SnapshotSection, SnapshotSource, SnapshotVersion,
    decode_global_property_chain_id,
};
use reqwest::Client;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Maximum permitted `eosio::chain::block_state` section size (`16 MiB` safety bound).
const MAX_BLOCK_STATE_SECTION_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted `eosio::chain::global_property_object` section size (`4 MiB` safety bound).
const MAX_GLOBAL_PROPERTY_SECTION_BYTES: usize = 4 * 1024 * 1024;

/// Maximum compressed bytes fetched when streaming only the bootstrap prefix from a public URL.
const URL_BOOTSTRAP_PREFIX_BYTES: usize = 512 * 1024;

/// Maximum uncompressed prefix bytes buffered while streaming a full SHA-256 pinned URL download.
const PINNED_URL_PREFIX_BUFFER_BYTES: usize = 1024 * 1024;

/// Options controlling snapshot bootstrap transport security and integrity checks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotBootstrapOptions {
    /// Allow plain `http://` snapshot URLs (default: `false`; `https://` is required).
    pub allow_insecure_http: bool,
    /// Optional expected `SHA-256` digest pinning the raw snapshot bytes (file or URL stream).
    pub expected_sha256: Option<Checksum256>,
    /// Optional expected `chain_id` verified against `global_property_object` if present.
    pub expected_chain_id: Option<Checksum256>,
}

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
    /// Plain `http://` URL was supplied without opting into `--allow-insecure-http`.
    #[error(
        "plain http:// snapshot URL rejected (use https:// or pass --allow-insecure-http): {0}"
    )]
    InsecureUrl(String),
    /// Snapshot raw SHA-256 digest did not match the pinned `--snapshot-sha256` value.
    #[error("snapshot SHA-256 mismatch: expected {expected}, actual {actual}")]
    Sha256Mismatch {
        /// Expected digest supplied via `--snapshot-sha256`.
        expected: Checksum256,
        /// Actual SHA-256 digest of the snapshot stream.
        actual: Checksum256,
    },
    /// Snapshot `global_property_object.chain_id` did not match the configured chain spec.
    #[error("snapshot chain_id mismatch: expected {expected}, snapshot has {actual}")]
    ChainIdMismatch {
        /// Expected chain ID from `--chain-spec`.
        expected: Checksum256,
        /// Actual chain ID decoded from `eosio::chain::global_property_object`.
        actual: Checksum256,
    },
    /// HTTP streaming error when fetching a remote snapshot.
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
    /// Raw SHA-256 digest of the snapshot bytes when `--snapshot-sha256` pinning ran.
    pub snapshot_sha256: Option<Checksum256>,
    /// `chain_id` decoded from `global_property_object` when verified from the snapshot.
    pub snapshot_chain_id: Option<Checksum256>,
    /// Verified initial Savanna light-client block-header state.
    pub state: SavannaBlockHeaderState,
}

/// Extracts the raw `eosio::chain::block_state` section payload from any [`SnapshotSource`]
/// without decompressing subsequent contract state tables.
pub fn extract_block_state_section_bytes(
    source: SnapshotSource<'_>,
) -> Result<(SnapshotVersion, Vec<u8>), BootstrapError> {
    let (version, payload, _) = extract_block_state_and_chain_id(source, false)?;
    Ok((version, payload))
}

fn extract_block_state_and_chain_id(
    source: SnapshotSource<'_>,
    scan_for_chain_id: bool,
) -> Result<(SnapshotVersion, Vec<u8>, Option<Checksum256>), BootstrapError> {
    let mut reader = SnapshotFrameReader::open(source, false)?;
    let version = reader.version();
    let mut block_state_payload: Option<Vec<u8>> = None;
    let mut snapshot_chain_id: Option<Checksum256> = None;

    loop {
        let next = match reader.next_section() {
            Ok(frame) => frame,
            // Truncated URL prefix snapshots legitimately end after `block_state` before
            // reaching `global_property_object`.
            Err(_) if block_state_payload.is_some() => break,
            Err(e) => return Err(BootstrapError::Snapshot(e)),
        };
        let Some(frame) = next else {
            break;
        };

        let mut stream = reader.section_stream(&frame);
        if frame.kind == Some(SnapshotSection::BlockState) {
            if frame.rows != 1 {
                return Err(BootstrapError::InvalidState(format!(
                    "expected 1 block_state row, found {}",
                    frame.rows
                )));
            }
            let payload = stream.read_all_bounded(MAX_BLOCK_STATE_SECTION_BYTES)?;
            block_state_payload = Some(payload);
            if !scan_for_chain_id {
                break;
            }
            continue;
        }

        if scan_for_chain_id && frame.kind == Some(SnapshotSection::GlobalProperty) {
            if frame.rows == 1
                && let Ok(gp_bytes) = stream.read_all_bounded(MAX_GLOBAL_PROPERTY_SECTION_BYTES)
                && let Ok(cid) = decode_global_property_chain_id(&gp_bytes)
            {
                snapshot_chain_id = Some(cid);
            }
            if block_state_payload.is_some() {
                break;
            }
            continue;
        }

        if let Err(e) = stream.skip_remaining() {
            if block_state_payload.is_some() {
                break;
            }
            return Err(BootstrapError::Snapshot(e));
        }
    }

    let payload = block_state_payload.ok_or(BootstrapError::Snapshot(
        SnapshotError::MissingSection(SnapshotSection::BlockState.section_name()),
    ))?;
    Ok((version, payload, snapshot_chain_id))
}

fn sha256_file(path: &Path) -> Result<Checksum256, BootstrapError> {
    let mut file = File::open(path).map_err(|e| {
        BootstrapError::Snapshot(SnapshotError::Io(format!("open '{}': {e}", path.display())))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            BootstrapError::Snapshot(SnapshotError::Io(format!("read '{}': {e}", path.display())))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(Checksum256::from_bytes(digest))
}

/// Streams a local Spring v8 portable snapshot (`.bin`, `.bin.gz`, or `.bin.zst`) until
/// `eosio::chain::block_state` and constructs a verified [`SavannaBlockHeaderState`].
pub fn load_snapshot_bootstrap(path: &Path) -> Result<LoadedBootstrap, BootstrapError> {
    load_snapshot_bootstrap_with_options(path, &SnapshotBootstrapOptions::default())
}

/// Streams a local Spring v8 portable snapshot with explicit SHA-256 pinning and optional
/// `chain_id` verification.
pub fn load_snapshot_bootstrap_with_options(
    path: &Path,
    options: &SnapshotBootstrapOptions,
) -> Result<LoadedBootstrap, BootstrapError> {
    load_snapshot_bootstrap_from_source_with_options(SnapshotSource::Path(path), options)
}

/// Decodes [`LoadedBootstrap`] from any [`SnapshotSource`] (file path or in-memory bytes).
pub fn load_snapshot_bootstrap_from_source(
    source: SnapshotSource<'_>,
) -> Result<LoadedBootstrap, BootstrapError> {
    load_snapshot_bootstrap_from_source_with_options(source, &SnapshotBootstrapOptions::default())
}

/// Decodes [`LoadedBootstrap`] from any [`SnapshotSource`] while enforcing optional
/// SHA-256 pinning and `global_property_object.chain_id` verification.
pub fn load_snapshot_bootstrap_from_source_with_options(
    source: SnapshotSource<'_>,
    options: &SnapshotBootstrapOptions,
) -> Result<LoadedBootstrap, BootstrapError> {
    let snapshot_sha256 = if let Some(expected) = options.expected_sha256 {
        let actual = match source {
            SnapshotSource::Path(path) => sha256_file(path)?,
            SnapshotSource::Bytes(bytes) => {
                let digest: [u8; 32] = Sha256::digest(bytes).into();
                Checksum256::from_bytes(digest)
            }
        };
        if actual != expected {
            return Err(BootstrapError::Sha256Mismatch { expected, actual });
        }
        Some(actual)
    } else {
        None
    };

    let (snapshot_version, payload, snapshot_chain_id) =
        extract_block_state_and_chain_id(source, options.expected_chain_id.is_some())?;
    if let (Some(expected), Some(actual)) = (options.expected_chain_id, snapshot_chain_id)
        && actual != expected
    {
        return Err(BootstrapError::ChainIdMismatch { expected, actual });
    }

    let section_bytes_len = payload.len();
    let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(&payload)?;
    let state = SavannaBlockHeaderState::from_bootstrap(bootstrap)?;
    Ok(LoadedBootstrap {
        snapshot_version,
        section_bytes_len,
        snapshot_sha256,
        snapshot_chain_id,
        state,
    })
}

fn validate_snapshot_url_scheme(
    url: &str,
    allow_insecure_http: bool,
) -> Result<(), BootstrapError> {
    let lower = url.trim().to_ascii_lowercase();
    if lower.starts_with("https://") {
        return Ok(());
    }
    if lower.starts_with("http://") {
        if allow_insecure_http {
            return Ok(());
        }
        return Err(BootstrapError::InsecureUrl(url.to_owned()));
    }
    Err(BootstrapError::Http(
        "snapshot URL must start with https:// (or http:// with --allow-insecure-http)".to_owned(),
    ))
}

/// Fetches a public HTTPS Spring v8 snapshot (`.bin`, `.bin.gz`, `.bin.zst`) and bootstraps
/// [`SavannaBlockHeaderState`] in memory.
///
/// Rejects plain `http://` URLs by default; use [`load_snapshot_bootstrap_from_url_with_options`]
/// to enable `--allow-insecure-http` or `--snapshot-sha256` pinning.
pub async fn load_snapshot_bootstrap_from_url(
    url: &str,
    timeout: Duration,
) -> Result<LoadedBootstrap, BootstrapError> {
    load_snapshot_bootstrap_from_url_with_options(
        url,
        timeout,
        &SnapshotBootstrapOptions::default(),
    )
    .await
}

/// Fetches a public Spring v8 snapshot URL with explicit transport security (`https://` vs
/// `--allow-insecure-http`), optional full-stream `--snapshot-sha256` pinning, and optional
/// `chain_id` verification.
pub async fn load_snapshot_bootstrap_from_url_with_options(
    url: &str,
    timeout: Duration,
    options: &SnapshotBootstrapOptions,
) -> Result<LoadedBootstrap, BootstrapError> {
    validate_snapshot_url_scheme(url, options.allow_insecure_http)?;

    let allow_insecure = options.allow_insecure_http;
    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 10 {
            attempt.error("too many HTTP redirects")
        } else if !allow_insecure && attempt.url().scheme() != "https" {
            attempt.error("refusing HTTPS-to-HTTP redirect downgrade without --allow-insecure-http")
        } else {
            attempt.follow()
        }
    });

    let client = Client::builder()
        .timeout(timeout)
        .redirect(redirect_policy)
        .user_agent("antelope-rust-light-client/0.1")
        .build()
        .map_err(|e| BootstrapError::Http(format!("HTTP client init failed: {e}")))?;

    let mut req = client.get(url);
    if options.expected_sha256.is_none() {
        let end_byte = URL_BOOTSTRAP_PREFIX_BYTES - 1;
        req = req.header(reqwest::header::RANGE, format!("bytes=0-{end_byte}"));
    }

    let mut resp = req
        .send()
        .await
        .map_err(|e| BootstrapError::Http(format!("GET {url} failed: {e}")))?;

    let status = resp.status();
    if !(status.is_success() || status == reqwest::StatusCode::PARTIAL_CONTENT) {
        return Err(BootstrapError::Http(format!(
            "GET {url} returned HTTP {status}"
        )));
    }

    if let Some(expected) = options.expected_sha256 {
        // Stream the full response body through SHA-256 in bounded memory while capturing
        // the leading bootstrap prefix for `block_state` extraction.
        let mut hasher = Sha256::new();
        let mut prefix = Vec::with_capacity(URL_BOOTSTRAP_PREFIX_BYTES);
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| BootstrapError::Http(format!("reading stream from {url}: {e}")))?
        {
            hasher.update(&chunk);
            if prefix.len() < PINNED_URL_PREFIX_BUFFER_BYTES {
                let take = chunk
                    .len()
                    .min(PINNED_URL_PREFIX_BUFFER_BYTES - prefix.len());
                prefix.extend_from_slice(&chunk[..take]);
            }
        }
        let digest: [u8; 32] = hasher.finalize().into();
        let actual = Checksum256::from_bytes(digest);
        if actual != expected {
            return Err(BootstrapError::Sha256Mismatch { expected, actual });
        }

        let decode_opts = SnapshotBootstrapOptions {
            allow_insecure_http: options.allow_insecure_http,
            expected_sha256: None, // already verified over full response bytes
            expected_chain_id: options.expected_chain_id,
        };
        let mut loaded = load_snapshot_bootstrap_from_source_with_options(
            SnapshotSource::Bytes(&prefix),
            &decode_opts,
        )?;
        loaded.snapshot_sha256 = Some(actual);
        return Ok(loaded);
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

    load_snapshot_bootstrap_from_source_with_options(SnapshotSource::Bytes(&prefix), options)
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

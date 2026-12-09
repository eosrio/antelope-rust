//! Initial full-state SHiP `chain_state_history` entry (PRR-061).
//!
//! Spring's `state_history_plugin` writes every row of every SHiP table into the first entry of
//! an empty `chain_state_history` log ("Placing initial state in block N"), so indexers can
//! rebuild tables from that entry. The entry can be many GB, far above the per-record ceilings
//! of the native SHiP formats, so it is stored apart from the regular records:
//!
//! - [`ShipInitialStateLocation::ChainStateHistory`] (`Spring` format): the entry is entry 0 of
//!   the Spring `chain_state_history` catalog, written by streaming, exactly as Spring stores
//!   it. The manifest only marks it, so the store can refuse to truncate it.
//! - [`ShipInitialStateLocation::Sidecar`] (`NativeV1`, `NativeV2`, `Hybrid`): the entry is a
//!   zlib-compressed sidecar file `ship_initial_state-<block>-<nonce>.bin` next to the store,
//!   served as the `deltas` of its block. The unique name lets a new sidecar never reuse the
//!   name of one that a reader still holds open (Windows keeps a deleted file's name until its
//!   last handle closes).
//!
//! The manifest `ship_initial_state.toml` is replaced atomically. A sidecar becomes visible only
//! once its manifest names it, so a crash while writing leaves an orphan that the next open
//! removes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use antelope_primitives::Checksum256;
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ship_store::ShipStoreError;
use crate::ship_store_spring::{CountingWriter, block_num_from_id};

/// Filename of the initial-state manifest inside a SHiP directory.
pub const SHIP_INITIAL_STATE_MANIFEST_FILENAME: &str = "ship_initial_state.toml";

/// Current schema version of [`ShipInitialStateManifest`].
pub const SHIP_INITIAL_STATE_MANIFEST_VERSION: u32 = 1;

const SIDECAR_PREFIX: &str = "ship_initial_state-";
const SIDECAR_EXT: &str = ".bin";
const TMP_EXT: &str = ".tmp";
const MANIFEST_TMP_PREFIX: &str = ".tmp.ship_initial_state.";

static NONCE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Where the initial full-state entry is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShipInitialStateLocation {
    /// A zlib sidecar file next to a native store.
    Sidecar,
    /// Entry 0 of the Spring `chain_state_history` catalog.
    ChainStateHistory,
}

/// Persisted `ship_initial_state.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShipInitialStateManifest {
    /// Schema version (`1`).
    pub version: u32,
    /// Lowercase hex chain id (empty when unknown).
    #[serde(default)]
    pub chain_id: String,
    /// Block whose post-apply state the entry holds.
    pub block_num: u32,
    /// Lowercase hex id of `block_num`.
    pub block_id: String,
    /// Lowercase hex id of `block_num - 1`.
    pub prev_block_id: String,
    /// Where the entry is stored.
    pub location: ShipInitialStateLocation,
    /// `false` while a Spring-format entry is being written.
    #[serde(default)]
    pub complete: bool,
    /// Sidecar file name (sidecar only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// Uncompressed entry length in bytes.
    #[serde(default)]
    pub uncompressed_len: u64,
    /// Stored (compressed) length in bytes.
    #[serde(default)]
    pub stored_len: u64,
    /// Lowercase hex SHA-256 of the uncompressed entry (sidecar only).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

/// The initial full-state entry a SHiP store holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShipInitialState {
    /// Block whose post-apply state the entry holds.
    pub block_num: u32,
    /// Id of `block_num`.
    pub block_id: Checksum256,
    /// Id of `block_num - 1`.
    pub prev_block_id: Checksum256,
    /// Where the entry is stored.
    pub location: ShipInitialStateLocation,
    /// `false` while a Spring-format entry is being written.
    pub complete: bool,
    /// Sidecar path (sidecar only).
    pub sidecar_path: Option<PathBuf>,
    /// Uncompressed entry length in bytes.
    pub uncompressed_len: u64,
    /// Stored (compressed) length in bytes.
    pub stored_len: u64,
    /// SHA-256 of the uncompressed entry (sidecar only).
    pub sha256: Option<[u8; 32]>,
}

impl ShipInitialState {
    fn to_manifest(&self, chain_id: Option<Checksum256>) -> ShipInitialStateManifest {
        ShipInitialStateManifest {
            version: SHIP_INITIAL_STATE_MANIFEST_VERSION,
            chain_id: chain_id.map(|id| id.to_string()).unwrap_or_default(),
            block_num: self.block_num,
            block_id: self.block_id.to_string(),
            prev_block_id: self.prev_block_id.to_string(),
            location: self.location,
            complete: self.complete,
            file: self
                .sidecar_path
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned()),
            uncompressed_len: self.uncompressed_len,
            stored_len: self.stored_len,
            sha256: self.sha256.map(hex::encode).unwrap_or_default(),
        }
    }

    fn from_manifest(dir: &Path, m: &ShipInitialStateManifest) -> Result<Self, ShipStoreError> {
        let corrupt = |what: String| {
            ShipStoreError::Corrupt(format!(
                "{what} in {} (pass --delete-state-history to rebuild the SHiP history)",
                dir.join(SHIP_INITIAL_STATE_MANIFEST_FILENAME).display()
            ))
        };
        if m.version != SHIP_INITIAL_STATE_MANIFEST_VERSION {
            return Err(corrupt(format!("unsupported version {}", m.version)));
        }
        let block_id = Checksum256::from_str(m.block_id.trim())
            .map_err(|err| corrupt(format!("invalid block_id: {err}")))?;
        let prev_block_id = Checksum256::from_str(m.prev_block_id.trim())
            .map_err(|err| corrupt(format!("invalid prev_block_id: {err}")))?;
        if m.block_num == 0 || block_num_from_id(&block_id) != m.block_num {
            return Err(corrupt(format!(
                "block_id does not belong to block_num {}",
                m.block_num
            )));
        }
        let sidecar_path = match (m.location, m.file.as_deref()) {
            (ShipInitialStateLocation::Sidecar, Some(name))
                if is_sidecar_name(name) && !name.contains(['/', '\\']) =>
            {
                Some(dir.join(name))
            }
            (ShipInitialStateLocation::Sidecar, _) => {
                return Err(corrupt("missing or invalid sidecar file name".to_owned()));
            }
            (ShipInitialStateLocation::ChainStateHistory, _) => None,
        };
        let sha256 = if m.sha256.is_empty() {
            None
        } else {
            let bytes = hex::decode(m.sha256.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| corrupt("invalid sha256".to_owned()))?;
            Some(bytes)
        };
        if m.location == ShipInitialStateLocation::Sidecar && (!m.complete || sha256.is_none()) {
            return Err(corrupt("incomplete sidecar entry".to_owned()));
        }
        Ok(Self {
            block_num: m.block_num,
            block_id,
            prev_block_id,
            location: m.location,
            complete: m.complete,
            sidecar_path,
            uncompressed_len: m.uncompressed_len,
            stored_len: m.stored_len,
            sha256,
        })
    }
}

fn is_sidecar_name(name: &str) -> bool {
    name.starts_with(SIDECAR_PREFIX) && name.ends_with(SIDECAR_EXT)
}

/// Reads `ship_initial_state.toml` from `dir`, if present.
pub(crate) fn read_manifest(dir: &Path) -> Result<Option<ShipInitialState>, ShipStoreError> {
    Ok(read_manifest_with_chain_id(dir)?.map(|(state, _)| state))
}

/// Reads `ship_initial_state.toml` from `dir`, if present, with the chain id it records
/// (`None` when the manifest records none).
pub(crate) fn read_manifest_with_chain_id(
    dir: &Path,
) -> Result<Option<(ShipInitialState, Option<Checksum256>)>, ShipStoreError> {
    let path = dir.join(SHIP_INITIAL_STATE_MANIFEST_FILENAME);
    let body = match fs::read_to_string(&path) {
        Ok(body) => body,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ShipStoreError::Io(err)),
    };
    let manifest: ShipInitialStateManifest = toml::from_str(&body).map_err(|err| {
        ShipStoreError::Corrupt(format!(
            "failed parsing {}: {err} (pass --delete-state-history to rebuild the SHiP history)",
            path.display()
        ))
    })?;
    let state = ShipInitialState::from_manifest(dir, &manifest)?;
    let chain_id = match manifest.chain_id.trim() {
        "" => None,
        hex => Some(Checksum256::from_str(hex).map_err(|err| {
            ShipStoreError::Corrupt(format!("invalid chain_id in {}: {err}", path.display()))
        })?),
    };
    Ok(Some((state, chain_id)))
}

/// `--delete-state-history` support: removes `ship_initial_state.toml`, every sidecar and every
/// temp file in `dir` while holding the directory's exclusive `.antelope.lock`, so the store
/// opens even when the marker or its sidecar is damaged (the history is deleted right after).
/// A pending Spring marker is kept: the open discards its torn `chain_state_history` entry,
/// which crash recovery would otherwise refuse.
pub(crate) fn remove_for_delete_state_history(dir: &Path) -> Result<(), ShipStoreError> {
    if !dir.join(SHIP_INITIAL_STATE_MANIFEST_FILENAME).is_file() {
        cleanup_orphans(dir, None);
        return Ok(());
    }
    let _lock = crate::segment_catalog::DirLock::acquire(dir).map_err(|err| match err {
        crate::segment_catalog::SegmentCatalogError::Io(io) => ShipStoreError::Io(io),
        other => ShipStoreError::Io(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("SHiP directory lock already held: {other}"),
        )),
    })?;
    let pending_spring = matches!(
        read_manifest(dir),
        Ok(Some(ShipInitialState {
            location: ShipInitialStateLocation::ChainStateHistory,
            complete: false,
            ..
        }))
    ) && dir
        .join(crate::ship_store_spring::SpringShipStream::ChainStateHistory.active_log_filename())
        .is_file();
    if !pending_spring {
        remove_manifest(dir)?;
    }
    cleanup_orphans(dir, None);
    Ok(())
}

/// Atomically replaces `ship_initial_state.toml` in `dir`.
pub(crate) fn write_manifest(
    dir: &Path,
    state: &ShipInitialState,
    chain_id: Option<Checksum256>,
) -> Result<(), ShipStoreError> {
    let body = toml::to_string_pretty(&state.to_manifest(chain_id)).map_err(|err| {
        ShipStoreError::Corrupt(format!(
            "failed serializing {SHIP_INITIAL_STATE_MANIFEST_FILENAME}: {err}"
        ))
    })?;
    let tmp = dir.join(format!("{MANIFEST_TMP_PREFIX}{}{TMP_EXT}", unique_nonce()));
    let result = (|| -> io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, dir.join(SHIP_INITIAL_STATE_MANIFEST_FILENAME))?;
        sync_dir(dir)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(ShipStoreError::Io)
}

/// Removes `ship_initial_state.toml` from `dir` (no error when absent).
pub(crate) fn remove_manifest(dir: &Path) -> Result<(), ShipStoreError> {
    match fs::remove_file(dir.join(SHIP_INITIAL_STATE_MANIFEST_FILENAME)) {
        Ok(()) => sync_dir(dir).map_err(ShipStoreError::Io),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(ShipStoreError::Io(err)),
    }
}

/// Removes temp files and sidecars in `dir` that no manifest names (`keep`). Runs on open, so
/// a sidecar that could not be unlinked while a reader held it is retried here.
pub(crate) fn cleanup_orphans(dir: &Path, keep: Option<&Path>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let keep_name = keep.and_then(Path::file_name);
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let orphan_tmp = (name.starts_with(SIDECAR_PREFIX)
            || name.starts_with(MANIFEST_TMP_PREFIX))
            && name.ends_with(TMP_EXT);
        let orphan_sidecar =
            is_sidecar_name(name) && keep_name.is_none_or(|k| k != std::ffi::OsStr::new(name));
        if (orphan_tmp || orphan_sidecar) && path.is_file() {
            match fs::remove_file(&path) {
                Ok(()) => tracing::info!(
                    path = %path.display(),
                    "removed an unreferenced SHiP initial-state file"
                ),
                Err(err) => tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "failed removing an unreferenced SHiP initial-state file; retrying on the next open"
                ),
            }
        }
    }
}

/// Removes a sidecar file; a failure (for example a reader still holding it on a platform that
/// refuses the unlink) is logged and left to [`cleanup_orphans`] on the next open.
pub(crate) fn remove_sidecar_file(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => tracing::warn!(
            path = %path.display(),
            error = %err,
            "failed removing the SHiP initial-state sidecar; it is removed on the next open"
        ),
    }
}

/// Streams the entry `write_payload` produces into a new zlib sidecar in `dir`, fsyncs and
/// renames it into place, then records it in the manifest. On error nothing is left behind.
pub(crate) fn write_sidecar(
    dir: &Path,
    block_num: u32,
    block_id: Checksum256,
    prev_block_id: Checksum256,
    chain_id: Option<Checksum256>,
    zlib_level: u32,
    write_payload: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
) -> Result<ShipInitialState, ShipStoreError> {
    let name = format!(
        "{SIDECAR_PREFIX}{block_num}-{}{SIDECAR_EXT}",
        unique_nonce()
    );
    let final_path = dir.join(&name);
    let tmp_path = dir.join(format!("{name}{TMP_EXT}"));
    let written = (|| -> io::Result<(u64, u64, [u8; 32])> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        let stored = CountingWriter::new(BufWriter::with_capacity(1 << 20, file));
        let mut encoder = ZlibEncoder::new(stored, Compression::new(zlib_level.min(9)));
        let (uncompressed, digest) = {
            let mut hashing = HashingWriter {
                inner: CountingWriter::new(&mut encoder),
                hasher: Sha256::new(),
            };
            write_payload(&mut hashing)?;
            (hashing.inner.count, hashing.hasher.finalize())
        };
        let stored = encoder.finish()?;
        let stored_len = stored.count;
        let file = stored_into_file(stored)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, &final_path)?;
        sync_dir(dir)?;
        Ok((uncompressed, stored_len, digest.into()))
    })();
    let (uncompressed_len, stored_len, sha256) = match written {
        Ok(v) => v,
        Err(err) => {
            let _ = fs::remove_file(&tmp_path);
            let _ = fs::remove_file(&final_path);
            return Err(ShipStoreError::Io(err));
        }
    };
    let state = ShipInitialState {
        block_num,
        block_id,
        prev_block_id,
        location: ShipInitialStateLocation::Sidecar,
        complete: true,
        sidecar_path: Some(final_path.clone()),
        uncompressed_len,
        stored_len,
        sha256: Some(sha256),
    };
    if let Err(err) = write_manifest(dir, &state, chain_id) {
        remove_sidecar_file(&final_path);
        return Err(err);
    }
    Ok(state)
}

fn stored_into_file(stored: CountingWriter<BufWriter<File>>) -> io::Result<File> {
    stored
        .into_inner()
        .into_inner()
        .map_err(io::IntoInnerError::into_error)
}

/// Checks that the sidecar of `state` exists with its recorded stored length.
pub(crate) fn verify_sidecar_file(state: &ShipInitialState) -> Result<(), ShipStoreError> {
    let Some(path) = state.sidecar_path.as_deref() else {
        return Ok(());
    };
    let len = match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(err) => {
            return Err(ShipStoreError::Corrupt(format!(
                "SHiP initial-state sidecar {} is unreadable: {err} (pass --delete-state-history to rebuild the SHiP history)",
                path.display()
            )));
        }
    };
    if len != state.stored_len {
        return Err(ShipStoreError::Corrupt(format!(
            "SHiP initial-state sidecar {} is {len} bytes, its manifest records {} (pass --delete-state-history to rebuild the SHiP history)",
            path.display(),
            state.stored_len
        )));
    }
    Ok(())
}

/// Opens a pass over the sidecar's uncompressed bytes. The reader fails when the data ends
/// before `uncompressed_len`, runs past it, or does not match the recorded SHA-256.
pub(crate) fn open_sidecar_reader(state: &ShipInitialState) -> io::Result<Box<dyn Read + Send>> {
    let path = state
        .sidecar_path
        .as_deref()
        .ok_or_else(|| io::Error::other("the SHiP initial state is not a sidecar"))?;
    let file = File::open(path)?;
    Ok(Box::new(VerifyingReader {
        inner: ZlibDecoder::new(BufReader::with_capacity(1 << 20, file)),
        remaining: state.uncompressed_len,
        hasher: Sha256::new(),
        expected: state.sha256,
        finished: false,
    }))
}

/// Reads the whole sidecar into memory when it fits `limit`, otherwise returns
/// [`ShipStoreError::EntryTooLargeForInline`] so the caller streams it.
pub(crate) fn read_sidecar_inline(
    state: &ShipInitialState,
    limit: usize,
) -> Result<Vec<u8>, ShipStoreError> {
    if state.uncompressed_len > limit as u64 {
        return Err(ShipStoreError::EntryTooLargeForInline {
            block_num: state.block_num,
            len: state.uncompressed_len,
            limit: limit as u64,
        });
    }
    let mut reader = open_sidecar_reader(state)?;
    let mut out = Vec::with_capacity(usize::try_from(state.uncompressed_len).unwrap_or(0));
    reader.read_to_end(&mut out)?;
    Ok(out)
}

struct HashingWriter<W: Write> {
    inner: CountingWriter<W>,
    hasher: Sha256,
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct VerifyingReader<R: Read> {
    inner: R,
    remaining: u64,
    hasher: Sha256,
    expected: Option<[u8; 32]>,
    finished: bool,
}

impl<R: Read> Read for VerifyingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.finished || buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            let mut probe = [0u8; 1];
            if self.inner.read(&mut probe)? != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "SHiP initial-state sidecar runs past its recorded length",
                ));
            }
            if let Some(expected) = self.expected {
                let actual: [u8; 32] = self.hasher.finalize_reset().into();
                if actual != expected {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "SHiP initial-state sidecar does not match its recorded SHA-256",
                    ));
                }
            }
            self.finished = true;
            return Ok(0);
        }
        let want = usize::try_from(self.remaining.min(buf.len() as u64)).unwrap_or(buf.len());
        let n = self.inner.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SHiP initial-state sidecar ends before its recorded length",
            ));
        }
        self.hasher.update(&buf[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn unique_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seq = NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{nanos:x}-{:x}-{seq:x}", std::process::id())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn sync_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

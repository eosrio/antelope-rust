//! Crash-safe "snapshot import in progress" marker for persistent state stores (PRR-058).
//!
//! A snapshot import streams the snapshot into the finalized backend in many batches, and the
//! state layer writes the finalized checkpoint and `block_state` in an early batch. A store whose
//! import was interrupted (crash, kill, power loss) or failed part way (truncated or corrupt
//! snapshot, disk full) can therefore look exactly like a complete store that is safe to resume.
//!
//! The node closes that gap without relying on the backend contents:
//!
//! 1. Before an import starts, [`SnapshotImportMarker::begin`] creates a marker file next to the
//!    state store and fsyncs both the file and its directory.
//! 2. Only after the import returned successfully and the backend was synced does
//!    [`SnapshotImportMarker::complete`] remove the marker and fsync the directory again.
//! 3. At startup, [`ensure_no_interrupted_snapshot_import`] refuses to open a store whose marker
//!    is still present, unless the operator explicitly asked to wipe it and import again
//!    (`--reset-from-snapshot`).
//!
//! The marker deliberately has no `Drop` cleanup: an import that returns an error or panics must
//! leave the marker behind.
//!
//! `antelope-state` also keeps an in-DB sentinel (`META_SNAPSHOT_LOADING_KEY`): it is durably
//! written before the import streams any section rows and cleared atomically with the final
//! checkpoint. [`ensure_no_incomplete_snapshot_load`] checks it at startup with the same
//! operator-facing message as the marker file. The two are independent defense in depth: the
//! marker survives a store whose sentinel write was lost, and the sentinel survives a missing
//! or deleted marker file (for example a store copied without its sibling marker).

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use antelope_state::{ChainState, FinalizedBackend};
use anyhow::{Context, Result, anyhow, bail};

use crate::segment_catalog::sync_dir;

/// Suffix appended to the state store file or directory name to form the marker file name
/// (`state-mdbx` -> `state-mdbx.snapshot-import-in-progress`).
pub const SNAPSHOT_IMPORT_MARKER_SUFFIX: &str = ".snapshot-import-in-progress";

/// Returns the marker path that guards the persistent state store at `state_path`.
///
/// The marker is a sibling of the store (for the default layout, inside the node data
/// directory), so it follows the store when a custom `redb_path` / `mdbx_path` is configured.
#[must_use]
pub fn snapshot_import_marker_path(state_path: &Path) -> PathBuf {
    match state_path.file_name() {
        Some(name) => {
            let mut marker_name = OsString::from(name);
            marker_name.push(SNAPSHOT_IMPORT_MARKER_SUFFIX);
            state_path.with_file_name(marker_name)
        }
        None => state_path.join(SNAPSHOT_IMPORT_MARKER_SUFFIX.trim_start_matches('.')),
    }
}

fn marker_parent_dir(marker: &Path) -> &Path {
    match marker.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Live marker for a snapshot import into a persistent state store.
#[derive(Debug)]
#[must_use = "an import marker must be completed after the import succeeds"]
pub struct SnapshotImportMarker {
    path: PathBuf,
}

impl SnapshotImportMarker {
    /// Durably creates (or overwrites) the marker for the store at `state_path`.
    ///
    /// The marker file contents and the directory entry are both fsynced before this returns,
    /// so a crash at any later point of the import leaves the marker on disk.
    ///
    /// # Errors
    ///
    /// Returns any I/O error from creating, writing, or syncing the marker.
    pub fn begin(state_path: &Path) -> io::Result<Self> {
        let path = snapshot_import_marker_path(state_path);
        let parent = marker_parent_dir(&path);
        fs::create_dir_all(parent)?;
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let store_name = state_path
            .file_name()
            .map_or_else(|| "state".into(), |n| n.to_string_lossy());
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;
        writeln!(
            file,
            "antelope-node snapshot import in progress\nstate_store={store_name}\nstarted_unix_ms={started_unix_ms}\n\
             This file is removed only after the import completes and is synced. If it is present,\n\
             the state store holds an incomplete import and the node will not resume it: restart\n\
             with --reset-from-snapshot and --snapshot <PATH_OR_URL> to wipe it and import again."
        )?;
        file.sync_all()?;
        drop(file);
        sync_dir(parent)?;
        Ok(Self { path })
    }

    /// Marker file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Durably removes the marker. Call only after the import returned successfully and the
    /// state backend was synced.
    ///
    /// # Errors
    ///
    /// Returns any I/O error from removing the marker or syncing its directory.
    pub fn complete(self) -> io::Result<()> {
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        sync_dir(marker_parent_dir(&self.path))
    }
}

/// Fails closed when the state store at `state_path` carries the marker of an import that never
/// completed.
///
/// With `reset_from_snapshot` the operator explicitly asked to wipe the store and import again,
/// so the marker is accepted (the new import overwrites it and removes it on success).
///
/// # Errors
///
/// Returns an operator-facing error when the marker is present and `reset_from_snapshot` is
/// `false`, or when the marker's presence cannot be determined.
pub fn ensure_no_interrupted_snapshot_import(
    state_path: &Path,
    reset_from_snapshot: bool,
) -> Result<()> {
    let marker = snapshot_import_marker_path(state_path);
    match fs::symlink_metadata(&marker) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => bail!(
            "cannot check snapshot import marker {}: {e}; refusing to resume state at {}",
            marker.display(),
            state_path.display()
        ),
    }
    if reset_from_snapshot {
        tracing::warn!(
            marker = %marker.display(),
            state = %state_path.display(),
            "previous snapshot import did not complete; --reset-from-snapshot wipes the partial state and imports again"
        );
        return Ok(());
    }
    tracing::error!(
        marker = %marker.display(),
        state = %state_path.display(),
        "previous snapshot import did not complete; refusing to resume partial state"
    );
    Err(interrupted_snapshot_import_error(
        state_path,
        &format!("marker {} is present", marker.display()),
    ))
}

/// Operator-facing error shared by the marker file and the in-DB sentinel checks: the state at
/// `state_path` holds an incomplete import (`evidence` names what proved it).
fn interrupted_snapshot_import_error(state_path: &Path, evidence: &str) -> anyhow::Error {
    anyhow!(
        "a previous snapshot import into {} did not complete ({evidence}): the import was interrupted or failed, so the state is incomplete and will not be resumed. Restart with --reset-from-snapshot and --snapshot <PATH_OR_URL> (or [chain].snapshot in --config) to wipe the partial state and import the snapshot again",
        state_path.display()
    )
}

/// Fails closed when the opened state store at `state_path` carries `antelope-state`'s in-DB
/// snapshot loading sentinel, i.e. a `load_from_v8_snapshot` started but never committed its
/// final checkpoint (PRR-058).
///
/// Uses the same operator-facing message as [`ensure_no_interrupted_snapshot_import`]. With
/// `reset_from_snapshot` the store is about to be wiped and imported again (the new import
/// clears the sentinel together with its final checkpoint), so the sentinel is accepted.
///
/// # Errors
///
/// Returns an operator-facing error when the sentinel is present and `reset_from_snapshot` is
/// `false`, or when the sentinel cannot be read.
pub fn ensure_no_incomplete_snapshot_load<B: FinalizedBackend>(
    state: &ChainState<B>,
    state_path: &Path,
    reset_from_snapshot: bool,
) -> Result<()> {
    let incomplete = state.has_incomplete_snapshot_load().with_context(|| {
        format!(
            "cannot check the snapshot load sentinel; refusing to resume state at {}",
            state_path.display()
        )
    })?;
    if !incomplete {
        return Ok(());
    }
    if reset_from_snapshot {
        tracing::warn!(
            state = %state_path.display(),
            "previous snapshot import did not complete (in-DB sentinel present); --reset-from-snapshot wipes the partial state and imports again"
        );
        return Ok(());
    }
    tracing::error!(
        state = %state_path.display(),
        "previous snapshot import did not complete (in-DB sentinel present); refusing to resume partial state"
    );
    Err(interrupted_snapshot_import_error(
        state_path,
        INCOMPLETE_LOAD_SENTINEL_EVIDENCE,
    ))
}

/// Evidence string reported when the in-DB sentinel (rather than the marker file) is present.
const INCOMPLETE_LOAD_SENTINEL_EVIDENCE: &str =
    "the state store still carries the in-progress snapshot load sentinel";

#[cfg(test)]
mod tests {
    use super::*;
    use antelope_state::{ReversibleLimits, SnapshotInput};
    use std::io::Read;
    use tempfile::TempDir;

    /// Raw (decompressed) bytes of the minimal Telos testnet v8 snapshot fixture.
    fn fixture_snapshot_raw() -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            "../../core/antelope-chain/tests/fixtures/telos_testnet_458494128_minimal.bin.gz",
        );
        let gz = fs::read(&path).expect("read snapshot fixture");
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(gz.as_slice())
            .read_to_end(&mut raw)
            .expect("decompress snapshot fixture");
        raw
    }

    #[test]
    fn prr058_in_db_sentinel_refuses_resume_with_marker_message_until_reset() {
        let raw = fixture_snapshot_raw();
        let state_path = Path::new("data").join("state.redb");

        // A complete import leaves no sentinel: resume is allowed.
        let mut complete = ChainState::new_in_memory(ReversibleLimits::default());
        complete
            .load_from_v8_snapshot(SnapshotInput::Bytes(&raw))
            .expect("complete import");
        ensure_no_incomplete_snapshot_load(&complete, &state_path, false)
            .expect("completed import resumes");

        // Interrupted import: the snapshot stream ends half way through (crash, truncated or
        // corrupt download). The state layer has already persisted its loading sentinel.
        let mut st = ChainState::new_in_memory(ReversibleLimits::default());
        st.load_from_v8_snapshot(SnapshotInput::Bytes(&raw[..raw.len() / 2]))
            .expect_err("truncated snapshot must fail to import");
        assert!(st.has_incomplete_snapshot_load().unwrap());

        let err = ensure_no_incomplete_snapshot_load(&st, &state_path, false)
            .expect_err("store with the in-DB sentinel must not be resumed");
        let msg = format!("{err:#}");
        assert!(
            msg.starts_with(&format!(
                "a previous snapshot import into {} did not complete (",
                state_path.display()
            )),
            "{msg}"
        );
        assert!(msg.contains(INCOMPLETE_LOAD_SENTINEL_EVIDENCE), "{msg}");
        assert!(
            msg.contains("Restart with --reset-from-snapshot and --snapshot <PATH_OR_URL>"),
            "{msg}"
        );

        // Same operator message as the marker file, apart from the evidence clause.
        let tmp = TempDir::new().unwrap();
        let marker_state = tmp.path().join("state.redb");
        drop(SnapshotImportMarker::begin(&marker_state).unwrap());
        let marker_msg = format!(
            "{:#}",
            ensure_no_interrupted_snapshot_import(&marker_state, false).unwrap_err()
        );
        let tail = |m: &str| m.split_once("): ").map(|(_, t)| t.to_owned()).unwrap();
        assert_eq!(tail(&msg), tail(&marker_msg));

        // `--reset-from-snapshot` accepts the store; the new import clears the sentinel.
        ensure_no_incomplete_snapshot_load(&st, &state_path, true).expect("reset re-imports");
        st.load_from_v8_snapshot(SnapshotInput::Bytes(&raw))
            .expect("re-import over partial state");
        assert!(!st.has_incomplete_snapshot_load().unwrap());
        ensure_no_incomplete_snapshot_load(&st, &state_path, false)
            .expect("re-imported store resumes");
    }

    #[test]
    fn marker_path_is_sibling_of_state_store() {
        let base = Path::new("data").join("state-mdbx");
        assert_eq!(
            snapshot_import_marker_path(&base),
            Path::new("data").join("state-mdbx.snapshot-import-in-progress")
        );
        let redb = Path::new("data").join("state.redb");
        assert_eq!(
            snapshot_import_marker_path(&redb),
            Path::new("data").join("state.redb.snapshot-import-in-progress")
        );
    }

    #[test]
    fn prr058_marker_left_behind_refuses_resume_until_reset() {
        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state-mdbx");
        ensure_no_interrupted_snapshot_import(&state, false).expect("no marker -> resume allowed");

        // Simulated interruption: the import began but never completed.
        let marker = SnapshotImportMarker::begin(&state).expect("begin marker");
        let marker_path = marker.path().to_path_buf();
        drop(marker);
        assert!(
            marker_path.exists(),
            "dropping the marker must not remove it"
        );
        let contents = fs::read_to_string(&marker_path).unwrap();
        assert!(contents.contains("--reset-from-snapshot"));

        let err = ensure_no_interrupted_snapshot_import(&state, false)
            .expect_err("interrupted import must not be resumed");
        let msg = format!("{err:#}");
        assert!(msg.contains("did not complete"), "{msg}");
        assert!(msg.contains("--reset-from-snapshot"), "{msg}");

        // Explicit reset is allowed to proceed (it re-imports over the partial state).
        ensure_no_interrupted_snapshot_import(&state, true).expect("reset re-imports");
    }

    #[test]
    fn prr058_completed_import_removes_marker() {
        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("nested").join("state.redb");
        let marker = SnapshotImportMarker::begin(&state).expect("begin marker");
        let marker_path = marker.path().to_path_buf();
        assert!(marker_path.exists());
        marker.complete().expect("complete marker");
        assert!(!marker_path.exists());
        ensure_no_interrupted_snapshot_import(&state, false).expect("completed import resumes");

        // Re-beginning over a stale marker overwrites it; completing is idempotent on disk.
        fs::write(&marker_path, b"stale").unwrap();
        let again = SnapshotImportMarker::begin(&state).expect("re-begin over stale marker");
        assert_ne!(fs::read(&marker_path).unwrap(), b"stale");
        again.complete().expect("complete again");
        assert!(!marker_path.exists());
    }
}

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

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};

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
    bail!(
        "a previous snapshot import into {} did not complete (marker {} is present): the import was interrupted or failed, so the state is incomplete and will not be resumed. Restart with --reset-from-snapshot and --snapshot <PATH_OR_URL> (or [chain].snapshot in --config) to wipe the partial state and import the snapshot again",
        state_path.display(),
        marker.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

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

//! Bounded crash-recovery tail truncation shared by the append-only block and SHiP stores
//! (PRR-057).
//!
//! When a store is opened after an unclean shutdown, its append-only files are verified forward
//! from the last index-anchored record until the first record that does not read back cleanly.
//! The bytes after that point are only treated as a torn tail from an interrupted write, and
//! truncated automatically, when they are bounded:
//!
//! - they lie within [`TORN_TAIL_WINDOW_BYTES`] of the last good record, or
//! - they are covered by the declared length of the first bad record (its header still carries
//!   the expected block number and a sane length, so it is the final, partially written record),
//! - and every byte past that bounded region is zero (an extent the filesystem allocated but the
//!   crashed writer never filled).
//!
//! Anything else is corruption in the middle of the file: the open fails closed with a precise
//! error and leaves the file untouched. Before an automatic truncation the bytes being removed
//! are copied to a backup file next to the original (`<name>.torn-tail-<offset>-<unix_ms>.bak`)
//! and the truncation is logged with byte counts.
//!
//! [`TailRecoveryMode::Repair`] lifts the bound for explicit operator repairs (see
//! [`crate::block_log::repair_block_log`]), which back up the original files before opening.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::segment_catalog::{read_exact_at, sync_dir};

/// Maximum distance (in bytes) between the last good record and EOF that open may truncate
/// automatically, unless the first bad record itself declares a longer extent.
pub const TORN_TAIL_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

/// Infix used in the names of backup files written before an automatic tail truncation.
pub const TORN_TAIL_BACKUP_INFIX: &str = ".torn-tail-";

const COPY_BUF_BYTES: usize = 64 * 1024;

/// How a store treats bytes that follow the first unreadable record when it is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TailRecoveryMode {
    /// Truncate only a bounded torn tail (after backing it up); fail closed on anything deeper.
    #[default]
    Bounded,
    /// Explicit operator repair: truncate at the first unreadable record wherever it is. Only
    /// used after the original files were copied to a backup directory.
    Repair,
}

/// Region `[valid_end, file_len)` of `path` that recovery wants to cut off.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TornTail<'a> {
    /// File being recovered (used for messages and to place the backup).
    pub path: &'a Path,
    /// End of the last record that verified cleanly.
    pub valid_end: u64,
    /// Current file length.
    pub file_len: u64,
    /// End offset declared by the header of the first unreadable record, when that header is
    /// plausible (expected block number, length within the format's limits).
    pub declared_record_end: Option<u64>,
}

/// Why a tail truncation was not authorized.
#[derive(Debug, Error)]
pub(crate) enum TailRecoveryError {
    /// I/O failure while inspecting or backing up the tail.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The unreadable region is not a bounded torn tail; the file was left untouched.
    #[error("{0}")]
    Refused(String),
}

/// Decides whether `tail` may be truncated and, in [`TailRecoveryMode::Bounded`], copies the
/// bytes that will be removed to a backup next to the file and logs the truncation.
///
/// Must be called before the caller mutates anything. Returns the backup path (if one was
/// written). `repair_hint` is appended to the refusal message to tell the operator what to do.
pub(crate) fn authorize_tail_truncation(
    file: &File,
    tail: TornTail<'_>,
    mode: TailRecoveryMode,
    repair_hint: &str,
) -> Result<Option<PathBuf>, TailRecoveryError> {
    let Some(removed) = tail.file_len.checked_sub(tail.valid_end).filter(|&r| r > 0) else {
        return Ok(None);
    };

    if mode == TailRecoveryMode::Repair {
        tracing::warn!(
            file = %tail.path.display(),
            valid_end = tail.valid_end,
            removed_bytes = removed,
            "block storage repair: truncating {removed} byte(s) after the last readable record \
             at offset {}",
            tail.valid_end
        );
        return Ok(None);
    }

    let bounded_end = bounded_end(&tail);
    if let Some(nonzero_at) = first_nonzero_byte(file, bounded_end, tail.file_len)? {
        let msg = format!(
            "{}: the record at byte offset {} is unreadable but is followed by {removed} more \
             byte(s) (non-zero data at offset {nonzero_at}, beyond the {}-byte torn-tail \
             window), so this is not a torn tail from an interrupted write; refusing to \
             truncate and leaving the file unmodified. {repair_hint}",
            tail.path.display(),
            tail.valid_end,
            TORN_TAIL_WINDOW_BYTES,
        );
        tracing::error!(
            file = %tail.path.display(),
            valid_end = tail.valid_end,
            file_len = tail.file_len,
            nonzero_at,
            "{msg}"
        );
        return Err(TailRecoveryError::Refused(msg));
    }

    let backup = write_tail_backup(file, tail.path, tail.valid_end, bounded_end)?;
    let zero_bytes = tail.file_len - bounded_end;
    tracing::warn!(
        file = %tail.path.display(),
        valid_end = tail.valid_end,
        removed_bytes = removed,
        backed_up_bytes = bounded_end - tail.valid_end,
        zero_bytes,
        backup = %backup.display(),
        "truncating torn tail: {removed} byte(s) after the last readable record at offset {} \
         (copied to {}; {zero_bytes} trailing zero byte(s) not copied)",
        tail.valid_end,
        backup.display()
    );
    Ok(Some(backup))
}

/// Returns `true` when `tail` would be authorized in [`TailRecoveryMode::Bounded`] (everything
/// past the bounded window is zero), without logging, backing up or mutating anything.
///
/// Lets a store with several recovery strategies pick one that keeps more history before it
/// commits to [`authorize_tail_truncation`].
pub(crate) fn tail_is_bounded(file: &File, tail: TornTail<'_>) -> io::Result<bool> {
    if tail.file_len <= tail.valid_end {
        return Ok(true);
    }
    Ok(first_nonzero_byte(file, bounded_end(&tail), tail.file_len)?.is_none())
}

/// End of the region that may be truncated (and is backed up) in [`TailRecoveryMode::Bounded`].
fn bounded_end(tail: &TornTail<'_>) -> u64 {
    tail.valid_end
        .saturating_add(TORN_TAIL_WINDOW_BYTES)
        .max(tail.declared_record_end.unwrap_or(0))
        .min(tail.file_len)
}

/// Writes `[from, to)` of `file` to a fresh backup file next to `path` and makes it durable.
fn write_tail_backup(file: &File, path: &Path, from: u64, to: u64) -> io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map_or_else(|| "data".into(), |n| n.to_string_lossy().into_owned());
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());

    let mut seq = 0u32;
    let (backup_path, mut out) = loop {
        let candidate = if seq == 0 {
            parent.join(format!(
                "{name}{TORN_TAIL_BACKUP_INFIX}{from}-{unix_ms}.bak"
            ))
        } else {
            parent.join(format!(
                "{name}{TORN_TAIL_BACKUP_INFIX}{from}-{unix_ms}.{seq}.bak"
            ))
        };
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(f) => break (candidate, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && seq < 1000 => seq += 1,
            Err(e) => return Err(e),
        }
    };

    let copy_res = (|| -> io::Result<()> {
        let mut buf = vec![0u8; COPY_BUF_BYTES];
        let mut pos = from;
        while pos < to {
            let n =
                usize::try_from((to - pos).min(COPY_BUF_BYTES as u64)).unwrap_or(COPY_BUF_BYTES);
            read_exact_at(file, pos, &mut buf[..n])?;
            out.write_all(&buf[..n])?;
            pos += n as u64;
        }
        out.sync_all()?;
        sync_dir(parent)
    })();
    if let Err(err) = copy_res {
        drop(out);
        let _ = std::fs::remove_file(&backup_path);
        return Err(err);
    }
    Ok(backup_path)
}

/// Returns the offset of the first non-zero byte in `[from, to)`, or `None` if all are zero.
fn first_nonzero_byte(file: &File, from: u64, to: u64) -> io::Result<Option<u64>> {
    let mut buf = vec![0u8; COPY_BUF_BYTES];
    let mut pos = from;
    while pos < to {
        let n = usize::try_from((to - pos).min(COPY_BUF_BYTES as u64)).unwrap_or(COPY_BUF_BYTES);
        read_exact_at(file, pos, &mut buf[..n])?;
        if let Some(i) = buf[..n].iter().position(|&b| b != 0) {
            return Ok(Some(pos + i as u64));
        }
        pos += n as u64;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write(dir: &Path, bytes: &[u8]) -> (PathBuf, File) {
        let path = dir.join("data.log");
        std::fs::write(&path, bytes).unwrap();
        (path.clone(), File::open(&path).unwrap())
    }

    fn backups(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.contains(TORN_TAIL_BACKUP_INFIX))
            })
            .collect()
    }

    #[test]
    fn prr057_small_tail_is_backed_up_and_authorized() {
        let tmp = TempDir::new().unwrap();
        let mut bytes = vec![1u8; 100];
        bytes.extend_from_slice(b"torn!");
        let (path, file) = write(tmp.path(), &bytes);
        let tail = TornTail {
            path: &path,
            valid_end: 100,
            file_len: bytes.len() as u64,
            declared_record_end: None,
        };
        let backup = authorize_tail_truncation(&file, tail, TailRecoveryMode::Bounded, "hint")
            .unwrap()
            .expect("backup written");
        assert_eq!(std::fs::read(&backup).unwrap(), b"torn!");
        assert_eq!(backups(tmp.path()), vec![backup]);
    }

    #[test]
    fn prr057_data_beyond_window_is_refused_without_backup() {
        let tmp = TempDir::new().unwrap();
        let len = TORN_TAIL_WINDOW_BYTES + 4096;
        let mut bytes = vec![0u8; len as usize];
        *bytes.last_mut().unwrap() = 7;
        let (path, file) = write(tmp.path(), &bytes);
        let tail = TornTail {
            path: &path,
            valid_end: 16,
            file_len: len,
            declared_record_end: Some(64),
        };
        let err = authorize_tail_truncation(&file, tail, TailRecoveryMode::Bounded, "HINT")
            .expect_err("deep data must be refused");
        let msg = err.to_string();
        assert!(matches!(err, TailRecoveryError::Refused(_)), "{msg}");
        assert!(msg.contains(&format!("offset {}", len - 1)), "{msg}");
        assert!(msg.contains("HINT"), "{msg}");
        assert!(backups(tmp.path()).is_empty());

        // Repair mode authorizes the same cut without a backup (originals were copied first).
        assert!(
            authorize_tail_truncation(&file, tail, TailRecoveryMode::Repair, "")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn prr057_declared_final_record_and_zero_fill_extend_the_window() {
        let tmp = TempDir::new().unwrap();
        let big = TORN_TAIL_WINDOW_BYTES + 8192;
        // A torn final record whose header declares it reaches past EOF.
        let bytes = vec![9u8; big as usize];
        let (path, file) = write(tmp.path(), &bytes);
        let tail = TornTail {
            path: &path,
            valid_end: 0,
            file_len: big,
            declared_record_end: Some(big + 10),
        };
        let backup = authorize_tail_truncation(&file, tail, TailRecoveryMode::Bounded, "")
            .unwrap()
            .unwrap();
        assert_eq!(std::fs::metadata(&backup).unwrap().len(), big);

        // A zero-filled extent past the window is a never-written allocation.
        let tmp2 = TempDir::new().unwrap();
        let mut zeros = vec![0u8; big as usize];
        zeros[..10].fill(3);
        let (path2, file2) = write(tmp2.path(), &zeros);
        let tail2 = TornTail {
            path: &path2,
            valid_end: 0,
            file_len: big,
            declared_record_end: None,
        };
        let backup2 = authorize_tail_truncation(&file2, tail2, TailRecoveryMode::Bounded, "")
            .unwrap()
            .unwrap();
        assert_eq!(
            std::fs::metadata(&backup2).unwrap().len(),
            TORN_TAIL_WINDOW_BYTES
        );
    }
}

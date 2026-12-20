//! Shared multi-TB stride-segmented storage catalog (`<prefix>-<start>-<end>.<log_ext>` /
//! `.<idx_ext>`), exclusive `.antelope.lock` single-writer directory lock, bounded LRU open-FD
//! cache, Windows-safe close-before-rename atomic rotation, and cross-filesystem (`EXDEV`)
//! archival fallback.
//!
//! 100% safe Rust (`unsafe_code = "deny"`), zero external crates beyond `std` and `thiserror`.
//! Designed to be shared across Spring `blocks.log`, Spring `state-history/`, and native
//! columnar Zstd stride backends without duplicating filesystem lifecycle invariants.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use thiserror::Error;

use crate::page_cache::{
    RemainingSealRange, SealedPageCachePolicy, SealedSegmentEvictor, advise_dontneed_file,
    advise_remaining_file, advise_remaining_path, record_durable_sync_for_test,
};

/// Default maximum number of open read-only segment OS file handles cached simultaneously.
pub const DEFAULT_FD_CACHE_CAP: usize = 16;

/// Exclusive single-writer lock file name created inside writable storage directories.
pub const ANTELOPE_LOCK_FILE_NAME: &str = ".antelope.lock";

static ARCHIVE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors raised by [`DirLock`], [`LruFdCache`], and [`SegmentCatalog`].
#[derive(Debug, Error)]
pub enum SegmentCatalogError {
    /// Underlying filesystem I/O failure.
    #[error("segment catalog I/O error: {0}")]
    Io(#[from] io::Error),
    /// Another writer already holds the exclusive `.antelope.lock` on this directory.
    #[error("exclusive directory lock already held: {}", path.display())]
    LockHeld {
        /// Path of the locked `.antelope.lock` file.
        path: PathBuf,
    },
    /// Two retained segments cover overlapping block numbers.
    #[error(
        "overlapping segment ranges in catalog: {prev_first}..={prev_last} overlaps {next_first}..={next_last}"
    )]
    OverlappingSegments {
        /// First block of the earlier segment.
        prev_first: u32,
        /// Last block of the earlier segment.
        prev_last: u32,
        /// First block of the overlapping segment.
        next_first: u32,
        /// Last block of the overlapping segment.
        next_last: u32,
    },
    /// Supplied inclusive block range is invalid (`first == 0` or `first > last`).
    #[error("invalid segment block range: {first}..={last}")]
    InvalidRange {
        /// First block number.
        first: u32,
        /// Last block number.
        last: u32,
    },
    /// Corrupt or inconsistent catalog metadata.
    #[error("corrupt segment catalog: {0}")]
    Corrupt(String),
}

/// Exclusive OS-level single-writer lock guarding `<dir>/.antelope.lock`.
///
/// Uses `std::fs::File::try_lock()` (stable since Rust 1.89; `flock(2)` on Unix,
/// `LockFileEx` on Windows) so concurrent `antelope-node` processes cannot corrupt a writable
/// storage directory. The lock file is intentionally left on disk on drop to avoid Unix
/// unlink-while-locked inode races.
#[derive(Debug)]
pub struct DirLock {
    path: PathBuf,
    file: File,
}

impl DirLock {
    /// Acquires an exclusive non-blocking OS lock on `<dir>/.antelope.lock`.
    ///
    /// Creates `dir` if it does not yet exist. Returns [`SegmentCatalogError::LockHeld`]
    /// immediately if another handle or process already holds the lock.
    pub fn acquire(dir: impl AsRef<Path>) -> Result<Self, SegmentCatalogError> {
        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;
        let path = dir.join(ANTELOPE_LOCK_FILE_NAME);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;

        match file.try_lock() {
            Ok(()) => {
                // Record owning PID for operator diagnostics after lock acquisition succeeds.
                let _ = file.set_len(0);
                let _ = file.seek(SeekFrom::Start(0));
                let _ = writeln!(file, "pid={}", std::process::id());
                let _ = file.flush();
                Ok(Self { path, file })
            }
            Err(TryLockError::WouldBlock) => Err(SegmentCatalogError::LockHeld { path }),
            Err(TryLockError::Error(err)) => Err(SegmentCatalogError::Io(err)),
        }
    }

    /// Returns the filesystem path of the `.antelope.lock` file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Telemetry snapshot for [`LruFdCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FdCacheStats {
    /// Number of open OS file handles currently held in the cache (`<= capacity`).
    pub cached_handles: usize,
    /// Configured maximum handle capacity.
    pub capacity: usize,
    /// Cumulative cache hits.
    pub hits: u64,
    /// Cumulative cache misses resulting in an OS `File::open`.
    pub misses: u64,
    /// Cumulative LRU handle evictions.
    pub evictions: u64,
}

#[derive(Debug)]
struct LruFdInner {
    capacity: usize,
    /// Front = least recently used; Back = most recently used.
    entries: VecDeque<(PathBuf, Arc<File>)>,
    hits: u64,
    misses: u64,
    evictions: u64,
}

/// Thread-safe bounded LRU cache of read-only OS [`File`] handles.
///
/// Prevents open file-descriptor exhaustion across multi-TB archives containing hundreds or
/// thousands of stride segments while keeping hot segment handles warm for sequential and
/// random lookups.
#[derive(Debug)]
pub struct LruFdCache {
    inner: Mutex<LruFdInner>,
}

impl LruFdCache {
    /// Creates a new bounded LRU handle cache with the given `capacity` (clamped to `>= 1`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Mutex::new(LruFdInner {
                capacity: capacity.max(1),
                entries: VecDeque::with_capacity(capacity.max(1)),
                hits: 0,
                misses: 0,
                evictions: 0,
            }),
        }
    }

    /// Returns a cached read-only [`File`] handle for `path`, or opens `path` read-only and
    /// inserts it as most-recently-used (evicting the oldest handle if at capacity).
    pub fn get_or_open(&self, path: &Path) -> Result<Arc<File>, SegmentCatalogError> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = inner.entries.iter().position(|(p, _)| p == path) {
            let entry = inner.entries.remove(pos).expect("position valid");
            let file = Arc::clone(&entry.1);
            inner.entries.push_back(entry);
            inner.hits += 1;
            return Ok(file);
        }
        drop(inner);

        // Open outside the mutex so filesystem latency does not block cache hits on other paths.
        let opened = Arc::new(File::open(path)?);

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Re-check in case another thread raced and inserted the same path while we opened.
        if let Some(pos) = inner.entries.iter().position(|(p, _)| p == path) {
            let entry = inner.entries.remove(pos).expect("position valid");
            let file = Arc::clone(&entry.1);
            inner.entries.push_back(entry);
            inner.hits += 1;
            return Ok(file);
        }

        inner.misses += 1;
        while inner.entries.len() >= inner.capacity {
            if inner.entries.pop_front().is_some() {
                inner.evictions += 1;
            }
        }
        inner
            .entries
            .push_back((path.to_path_buf(), Arc::clone(&opened)));
        Ok(opened)
    }

    /// Evicts and drops any cached handle for `path` (mandatory on Windows before renaming or
    /// unlinking a segment file). Returns `true` if an entry was removed.
    pub fn evict_path(&self, path: &Path) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = inner.entries.iter().position(|(p, _)| p == path) {
            inner.entries.remove(pos);
            true
        } else {
            false
        }
    }

    /// Drops all cached file handles.
    pub fn clear(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.clear();
    }

    /// Returns the number of handles currently cached.
    #[must_use]
    pub fn len(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.len()
    }

    /// Returns `true` if no handles are currently cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the configured maximum handle capacity.
    #[must_use]
    pub fn capacity(&self) -> usize {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.capacity
    }

    /// Returns a telemetry snapshot of current handle count, hits, misses, and evictions.
    #[must_use]
    pub fn stats(&self) -> FdCacheStats {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        FdCacheStats {
            cached_handles: inner.entries.len(),
            capacity: inner.capacity,
            hits: inner.hits,
            misses: inner.misses,
            evictions: inner.evictions,
        }
    }
}

/// Reads exactly `buf.len()` bytes from `file` starting at `offset` using positioned I/O
/// (`pread` on Unix, `seek_read` on Windows) without requiring `&mut File` or `unsafe`.
pub fn read_exact_at(file: &File, offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
    if buf.is_empty() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt as _;
        let _ = &mut buf;
        file.read_exact_at(buf, offset)
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt as _;
        let mut cur_offset = offset;
        while !buf.is_empty() {
            match file.seek_read(buf, cur_offset) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "failed to fill whole buffer at offset",
                    ));
                }
                Ok(n) => {
                    cur_offset = cur_offset.checked_add(n as u64).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow")
                    })?;
                    buf = &mut buf[n..];
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[cfg(not(any(unix, windows)))]
    {
        use std::io::Read as _;
        let mut reader = file;
        reader.seek(SeekFrom::Start(offset))?;
        reader.read_exact(buf)
    }
}

/// Syncs directory metadata on Unix (making prior renames/unlinks durable across power loss).
/// No-op on Windows where directory handles cannot be `fsync`'d via `File::open`.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let handle = File::open(dir)?;
        handle.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

/// Method used by [`move_file_atomic_or_cross_fs`] to relocate a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveMethod {
    /// Same-filesystem atomic `rename`.
    AtomicRename,
    /// Cross-filesystem fallback: stream-copy to `<dst_dir>/.tmp.*` -> `sync_all()` -> atomic
    /// `rename()` -> `unlink()` source.
    CrossFsCopyRenameUnlink,
}

fn is_cross_device_error(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::CrossesDevices {
        return true;
    }
    #[cfg(unix)]
    {
        // POSIX `EXDEV` = 18 on Linux, macOS, and BSDs.
        if err.raw_os_error() == Some(18) {
            return true;
        }
    }
    #[cfg(windows)]
    {
        // Win32 `ERROR_NOT_SAME_DEVICE` = 17.
        if err.raw_os_error() == Some(17) {
            return true;
        }
    }
    false
}

/// Moves `src` to `dst` using atomic `fs::rename`, automatically falling back to
/// [`copy_sync_rename_unlink`] on cross-filesystem (`EXDEV` / `ERROR_NOT_SAME_DEVICE`) errors.
///
/// Close writer handles before moving. Detached Windows readers must share delete access.
pub fn move_file_atomic_or_cross_fs(
    src: &Path,
    dst: &Path,
) -> Result<MoveMethod, SegmentCatalogError> {
    move_file_atomic_or_cross_fs_with_advice(src, dst, false)
}

fn move_file_atomic_or_cross_fs_with_advice(
    src: &Path,
    dst: &Path,
    advise_on_cross_fs: bool,
) -> Result<MoveMethod, SegmentCatalogError> {
    if let Some(dst_parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(dst_parent)?;
    }

    match fs::rename(src, dst) {
        Ok(()) => {
            if let Some(dst_parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_dir(dst_parent)?;
            }
            if let Some(src_parent) = src.parent().filter(|p| !p.as_os_str().is_empty())
                && dst.parent() != src.parent()
            {
                sync_dir(src_parent)?;
            }
            Ok(MoveMethod::AtomicRename)
        }
        Err(err) if is_cross_device_error(&err) => {
            copy_sync_rename_unlink_with_advice(src, dst, advise_on_cross_fs)?;
            Ok(MoveMethod::CrossFsCopyRenameUnlink)
        }
        Err(err) => Err(SegmentCatalogError::Io(err)),
    }
}

/// Durable cross-filesystem move: stream-copies `src` into `<dst_dir>/.tmp.<name>.<pid>.<seq>`,
/// calls `sync_all()`, closes both file handles, atomically renames the temp file onto `dst`,
/// syncs parent directories on Unix, and finally unlinks `src`.
///
/// If any step prior to unlinking `src` fails, the partial temp file is removed and `src` is
/// left intact.
pub fn copy_sync_rename_unlink(src: &Path, dst: &Path) -> Result<(), SegmentCatalogError> {
    copy_sync_rename_unlink_with_advice(src, dst, false)
}

pub(crate) fn copy_sync_rename_unlink_with_advice(
    src: &Path,
    dst: &Path,
    advise_dontneed: bool,
) -> Result<(), SegmentCatalogError> {
    let dst_parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dst_parent)?;

    let dst_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("segment");
    let seq = ARCHIVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dst_parent.join(format!(".tmp.{dst_name}.{}.{seq}", std::process::id()));

    let stage_result = (|| -> Result<(), SegmentCatalogError> {
        let mut src_file = File::open(src)?;
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        io::copy(&mut src_file, &mut tmp_file)?;
        tmp_file.sync_all()?;
        record_durable_sync_for_test(&tmp_file);
        if advise_dontneed {
            advise_dontneed_file(&tmp_file, 0, 0, Some(dst));
            advise_dontneed_file(&src_file, 0, 0, Some(src));
        }
        // Explicitly close both handles before rename/unlink (mandatory on Windows).
        drop(tmp_file);
        drop(src_file);

        fs::rename(&tmp_path, dst)?;
        sync_dir(dst_parent)?;
        Ok(())
    })();

    if let Err(err) = stage_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    retire_moved_file(src)?;
    if let Some(src_parent) = src.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_dir(src_parent)?;
    }
    Ok(())
}

/// On exFAT, unlinking a file held by a delete-sharing reader reserves its
/// name until the last handle closes. Free the reusable name *before* unlink.
/// The caller has already installed the replacement or archive.
pub(crate) fn retire_moved_file(src: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let seq = ARCHIVE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let retired = src.with_file_name(format!(".tmp.retired.{}.{seq}", std::process::id()));
        fs::rename(src, &retired)?;
        fs::remove_file(retired)
    }
    #[cfg(not(windows))]
    fs::remove_file(src)
}

/// Only call under the store's writer lock. A crash between rename and
/// unlink can leave files in either the active or retained directory.
#[cfg(windows)]
pub(crate) fn cleanup_retired_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some((pid, seq)) = name
            .to_str()
            .and_then(|s| s.strip_prefix(".tmp.retired."))
            .and_then(|s| s.split_once('.'))
        else {
            continue;
        };
        if !pid.is_empty()
            && pid.bytes().all(|b| b.is_ascii_digit())
            && !seq.is_empty()
            && seq.bytes().all(|b| b.is_ascii_digit())
            && entry.file_type().is_ok_and(|t| t.is_file())
            && let Err(error) = fs::remove_file(entry.path())
        {
            tracing::warn!(path = %entry.path().display(), %error, "could not remove retired segment");
        }
    }
}

/// Resolves a relative or absolute catalog subdirectory against `base_dir`.
///
/// An empty path (`""`) resolves to `base_dir` (matching Spring `blocks-dir` default
/// `retained_dir = ""`).
#[must_use]
pub fn resolve_catalog_dir(base_dir: &Path, configured: &Path) -> PathBuf {
    if configured.as_os_str().is_empty() {
        base_dir.to_path_buf()
    } else if configured.is_absolute() {
        configured.to_path_buf()
    } else {
        base_dir.join(configured)
    }
}

/// Resolves an optional relative or absolute directory (such as `archive_dir`).
///
/// `None` or an empty path resolves to `None` (indicating O(1) `unlink()` eviction rather than
/// archival).
#[must_use]
pub fn resolve_optional_dir(base_dir: &Path, configured: Option<&Path>) -> Option<PathBuf> {
    let raw = configured?;
    if raw.as_os_str().is_empty() {
        None
    } else if raw.is_absolute() {
        Some(raw.to_path_buf())
    } else {
        Some(base_dir.join(raw))
    }
}

/// Parses a rotated stride segment filename matching `^<prefix>-(\d+)-(\d+)\.<ext>$`.
///
/// Returns `Some((first_block_num, last_block_num))` iff both components are strictly ASCII
/// decimal `u32` values satisfying `1 <= first_block_num <= last_block_num`.
#[must_use]
pub fn parse_segment_filename(file_name: &str, prefix: &str, ext: &str) -> Option<(u32, u32)> {
    let rest = file_name.strip_prefix(prefix)?.strip_prefix('-')?;
    let suffix = format!(".{ext}");
    let range_part = rest.strip_suffix(&suffix)?;
    let (start_str, end_str) = range_part.split_once('-')?;
    if start_str.is_empty()
        || end_str.is_empty()
        || !start_str.bytes().all(|b| b.is_ascii_digit())
        || !end_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let start: u32 = start_str.parse().ok()?;
    let end: u32 = end_str.parse().ok()?;
    if start == 0 || start > end {
        return None;
    }
    Some((start, end))
}

/// Formats a canonical rotated segment filename `<prefix>-<first>-<last>.<ext>`.
#[must_use]
pub fn format_segment_filename(prefix: &str, first: u32, last: u32, ext: &str) -> String {
    format!("{prefix}-{first}-{last}.{ext}")
}

/// Configuration for [`SegmentCatalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentCatalogConfig {
    /// Base storage directory where active files and `.antelope.lock` live.
    pub base_dir: PathBuf,
    /// Directory where rotated stride segments live (may equal `base_dir`, e.g. Spring `blocks/`).
    pub retained_dir: PathBuf,
    /// Optional cold archival directory. When `None`, evicted segments are unlinked in `O(1)`.
    pub archive_dir: Option<PathBuf>,
    /// Filename prefix (e.g. `"blocks"`, `"trace_history"`, `"ship"`).
    pub prefix: String,
    /// Log/data file extension without leading dot (e.g. `"log"`, `"zseg"`).
    pub log_ext: String,
    /// Index file extension without leading dot (e.g. `"index"`, `"zidx"`).
    pub idx_ext: String,
    /// Stride length in blocks (`0` disables automatic rotation).
    pub stride: u32,
    /// Maximum number of retained rotated segments (`None` = unlimited).
    pub max_retained_files: Option<usize>,
    /// Maximum number of open segment OS file handles cached simultaneously (default `16`).
    pub fd_cache_cap: usize,
    /// Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction policy for sealed segments.
    pub page_cache: SealedPageCachePolicy,
}

impl SegmentCatalogConfig {
    /// Builds a catalog configuration using Spring `blocks/` defaults (`prefix = "blocks"`,
    /// `log_ext = "log"`, `idx_ext = "index"`, `retained_dir = base_dir`, `archive_dir = None`,
    /// `stride = 1_000_000`, `max_retained_files = None`, `fd_cache_cap = 16`).
    #[must_use]
    pub fn spring_blocks(base_dir: impl Into<PathBuf>) -> Self {
        let base_dir = base_dir.into();
        Self {
            retained_dir: base_dir.clone(),
            base_dir,
            archive_dir: None,
            prefix: "blocks".to_owned(),
            log_ext: "log".to_owned(),
            idx_ext: "index".to_owned(),
            stride: 1_000_000,
            max_retained_files: None,
            fd_cache_cap: DEFAULT_FD_CACHE_CAP,
            page_cache: SealedPageCachePolicy::default(),
        }
    }
}

/// Metadata for a single sealed rotated stride segment covering `first_block_num..=last_block_num`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentMeta {
    /// Inclusive first block number in this segment.
    pub first_block_num: u32,
    /// Inclusive last block number in this segment.
    pub last_block_num: u32,
    /// Path to `<retained_dir>/<prefix>-<first>-<last>.<log_ext>`.
    pub log_path: PathBuf,
    /// Path to `<retained_dir>/<prefix>-<first>-<last>.<idx_ext>`.
    pub index_path: PathBuf,
    /// Size of the segment log file in bytes.
    pub log_bytes: u64,
    /// Size of the companion index file in bytes (`0` if missing).
    pub index_bytes: u64,
    /// Whether the companion index file existed on disk during scan/registration.
    pub has_index: bool,
}

impl SegmentMeta {
    /// Number of blocks in the inclusive range `first_block_num..=last_block_num`.
    #[must_use]
    pub const fn block_span(&self) -> u64 {
        (self.last_block_num as u64) - (self.first_block_num as u64) + 1
    }
}

/// Disposition recorded when a rotated segment is evicted by retention limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvictionAction {
    /// Segment files were moved to `archive_dir`.
    Archived {
        /// Destination path of the archived log file.
        archive_log_path: PathBuf,
        /// Destination path of the archived index file (if present).
        archive_index_path: Option<PathBuf>,
        /// Move method used for the log file.
        move_method: MoveMethod,
    },
    /// Segment files were permanently unlinked (`archive_dir` was `None`).
    Unlinked,
}

/// Details of one segment evicted during retention enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictedSegment {
    /// Metadata of the evicted segment prior to eviction.
    pub meta: SegmentMeta,
    /// Whether the segment was archived or unlinked.
    pub action: EvictionAction,
}

/// Result returned by [`SegmentCatalog::rotate_active_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationOutcome {
    /// Newly rotated segment metadata.
    pub rotated: SegmentMeta,
    /// Any segments evicted (archived or unlinked) to satisfy `max_retained_files`.
    pub evicted: Vec<EvictedSegment>,
}

/// Sorted, binary-searchable stride segment catalog with a bounded LRU read-only FD cache,
/// Windows-safe close-before-rename rotation, and cross-FS archival/pruning.
#[derive(Debug)]
pub struct SegmentCatalog {
    config: SegmentCatalogConfig,
    segments: Vec<SegmentMeta>,
    fd_cache: LruFdCache,
    page_cache_evictor: SealedSegmentEvictor,
}

impl SegmentCatalog {
    /// Scans `config.retained_dir` (read-only; never creates directories or mutates files) and
    /// builds a validated, sorted catalog of rotated stride segments.
    pub fn open(config: SegmentCatalogConfig) -> Result<Self, SegmentCatalogError> {
        let fd_cache = LruFdCache::new(config.fd_cache_cap);
        let page_cache_evictor = SealedSegmentEvictor::new(config.page_cache);
        let mut catalog = Self {
            config,
            segments: Vec::new(),
            fd_cache,
            page_cache_evictor,
        };
        catalog.rescan()?;
        Ok(catalog)
    }

    /// Re-scans `retained_dir`, validating non-overlapping inclusive ranges in ascending order.
    pub fn rescan(&mut self) -> Result<(), SegmentCatalogError> {
        self.fd_cache.clear();
        self.segments.clear();
        self.page_cache_evictor.clear();

        let entries = match fs::read_dir(&self.config.retained_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(SegmentCatalogError::Io(e)),
        };

        let mut discovered = Vec::new();
        for entry_res in entries {
            let entry = entry_res?;
            let file_type = entry.file_type()?;
            if !file_type.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some((first_block_num, last_block_num)) =
                parse_segment_filename(&name, &self.config.prefix, &self.config.log_ext)
            else {
                continue;
            };

            let log_path = entry.path();
            let log_bytes = entry.metadata()?.len();
            let index_name = format_segment_filename(
                &self.config.prefix,
                first_block_num,
                last_block_num,
                &self.config.idx_ext,
            );
            let index_path = self.config.retained_dir.join(index_name);
            let (has_index, index_bytes) = match fs::metadata(&index_path) {
                Ok(meta) if meta.is_file() => (true, meta.len()),
                Ok(_) => (false, 0),
                Err(e) if e.kind() == io::ErrorKind::NotFound => (false, 0),
                Err(e) => return Err(SegmentCatalogError::Io(e)),
            };

            discovered.push(SegmentMeta {
                first_block_num,
                last_block_num,
                log_path,
                index_path,
                log_bytes,
                index_bytes,
                has_index,
            });
        }

        discovered.sort_by_key(|s| (s.first_block_num, s.last_block_num));
        for pair in discovered.windows(2) {
            let prev = &pair[0];
            let next = &pair[1];
            if prev.last_block_num >= next.first_block_num {
                return Err(SegmentCatalogError::OverlappingSegments {
                    prev_first: prev.first_block_num,
                    prev_last: prev.last_block_num,
                    next_first: next.first_block_num,
                    next_last: next.last_block_num,
                });
            }
        }

        self.segments = discovered;
        self.page_cache_evictor.seed_existing(
            self.segments
                .iter()
                .map(|seg| (seg.log_path.clone(), seg.log_bytes)),
            crate::page_cache::PAGE_CACHE_ALIGN_BYTES,
        );
        Ok(())
    }

    /// Returns the catalog configuration.
    #[must_use]
    pub const fn config(&self) -> &SegmentCatalogConfig {
        &self.config
    }

    /// Returns all retained segments sorted ascending by `first_block_num`.
    #[must_use]
    pub fn segments(&self) -> &[SegmentMeta] {
        &self.segments
    }

    /// Returns the number of retained rotated segments currently in the catalog.
    #[must_use]
    pub fn len(&self) -> usize {
        self.segments.len()
    }

    /// Returns `true` if no rotated segments exist in the catalog.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// Returns the earliest block number covered by retained segments, if any.
    #[must_use]
    pub fn first_block_num(&self) -> Option<u32> {
        self.segments.first().map(|s| s.first_block_num)
    }

    /// Returns the latest block number covered by retained segments, if any.
    #[must_use]
    pub fn last_block_num(&self) -> Option<u32> {
        self.segments.last().map(|s| s.last_block_num)
    }

    /// Total log bytes across all retained segments.
    #[must_use]
    pub fn total_log_bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.log_bytes).sum()
    }

    /// Total index bytes across all retained segments.
    #[must_use]
    pub fn total_index_bytes(&self) -> u64 {
        self.segments.iter().map(|s| s.index_bytes).sum()
    }

    /// Returns `true` when `stride > 0` and `last_appended_block_num` hits a stride boundary
    /// (`last_appended_block_num % stride == 0`), matching Spring `log_catalog`.
    #[must_use]
    pub const fn should_rotate(&self, last_appended_block_num: u32) -> bool {
        self.config.stride > 0
            && last_appended_block_num > 0
            && last_appended_block_num.is_multiple_of(self.config.stride)
    }

    /// Locates the index of the retained segment containing `block_num` in `O(log S)` time.
    #[must_use]
    pub fn find_segment_index(&self, block_num: u32) -> Option<usize> {
        if block_num == 0 || self.segments.is_empty() {
            return None;
        }
        let idx = self
            .segments
            .partition_point(|seg| seg.last_block_num < block_num);
        self.segments
            .get(idx)
            .filter(|seg| block_num >= seg.first_block_num && block_num <= seg.last_block_num)
            .map(|_| idx)
    }

    /// Locates the retained segment containing `block_num` in `O(log S)` time.
    #[must_use]
    pub fn find_segment(&self, block_num: u32) -> Option<&SegmentMeta> {
        self.find_segment_index(block_num)
            .and_then(|idx| self.segments.get(idx))
    }

    /// Returns all retained segments whose companion index file is currently missing on disk
    /// (e.g. after a crash between renaming `.log` and `.index`).
    #[must_use]
    pub fn orphan_log_segments(&self) -> Vec<&SegmentMeta> {
        self.segments.iter().filter(|s| !s.has_index).collect()
    }

    /// Records that a previously missing companion `.index` file has been rebuilt on disk.
    pub fn mark_index_present(&mut self, first_block_num: u32, index_bytes: u64) {
        if let Ok(idx) = self
            .segments
            .binary_search_by_key(&first_block_num, |s| s.first_block_num)
        {
            self.segments[idx].has_index = true;
            self.segments[idx].index_bytes = index_bytes;
        }
    }

    /// Computes the canonical rotated log path for `first_block_num..=last_block_num`.
    #[must_use]
    pub fn segment_log_path(&self, first_block_num: u32, last_block_num: u32) -> PathBuf {
        self.config.retained_dir.join(format_segment_filename(
            &self.config.prefix,
            first_block_num,
            last_block_num,
            &self.config.log_ext,
        ))
    }

    /// Computes the canonical rotated index path for `first_block_num..=last_block_num`.
    #[must_use]
    pub fn segment_index_path(&self, first_block_num: u32, last_block_num: u32) -> PathBuf {
        self.config.retained_dir.join(format_segment_filename(
            &self.config.prefix,
            first_block_num,
            last_block_num,
            &self.config.idx_ext,
        ))
    }

    /// Opens (or retrieves from the bounded LRU cache) a read-only handle to a segment's log file.
    pub fn open_segment_log(&self, seg: &SegmentMeta) -> Result<Arc<File>, SegmentCatalogError> {
        self.fd_cache.get_or_open(&seg.log_path)
    }

    /// Opens (or retrieves from the bounded LRU cache) a read-only handle to a segment's index
    /// file, returning `Ok(None)` if the companion index does not exist.
    pub fn open_segment_index(
        &self,
        seg: &SegmentMeta,
    ) -> Result<Option<Arc<File>>, SegmentCatalogError> {
        if !seg.has_index {
            return Ok(None);
        }
        match self.fd_cache.get_or_open(&seg.index_path) {
            Ok(file) => Ok(Some(file)),
            Err(SegmentCatalogError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Returns a reference to the bounded LRU open-FD cache.
    #[must_use]
    pub const fn fd_cache(&self) -> &LruFdCache {
        &self.fd_cache
    }

    /// Returns telemetry for the bounded LRU open-FD cache.
    #[must_use]
    pub fn fd_cache_stats(&self) -> FdCacheStats {
        self.fd_cache.stats()
    }

    /// Windows- and POSIX-safe atomic stride rotation of active log + index files into
    /// `retained_dir`.
    ///
    /// Enforces the close-before-rename invariant at the type level by consuming both active
    /// [`File`] handles by value:
    /// 1. Calls `sync_all()` on both active handles.
    /// 2. Explicitly closes (`drop`s) both active handles BEFORE any rename.
    /// 3. Moves `.log` FIRST, then `.index` SECOND (with `EXDEV` cross-FS fallback + Unix parent
    ///    directory `fsync`).
    /// 4. Registers the rotated segment and enforces `max_retained_files` (archiving to
    ///    `archive_dir` or unlinking oldest segments in `O(1)`).
    pub fn rotate_active_files(
        &mut self,
        active_log_file: File,
        active_index_file: File,
        active_log_path: &Path,
        active_index_path: &Path,
        first_block_num: u32,
        last_block_num: u32,
    ) -> Result<RotationOutcome, SegmentCatalogError> {
        self.rotate_active_files_with_remaining(
            active_log_file,
            active_index_file,
            active_log_path,
            active_index_path,
            first_block_num,
            last_block_num,
            RemainingSealRange::whole_file(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rotate_active_files_with_remaining(
        &mut self,
        active_log_file: File,
        active_index_file: File,
        active_log_path: &Path,
        active_index_path: &Path,
        first_block_num: u32,
        last_block_num: u32,
        remaining_seal: RemainingSealRange,
    ) -> Result<RotationOutcome, SegmentCatalogError> {
        if first_block_num == 0 || first_block_num > last_block_num {
            return Err(SegmentCatalogError::InvalidRange {
                first: first_block_num,
                last: last_block_num,
            });
        }

        // Verify the incoming segment does not overlap any existing retained segment.
        let insert_pos = self
            .segments
            .partition_point(|s| s.first_block_num < first_block_num);
        if insert_pos > 0 {
            let prev = &self.segments[insert_pos - 1];
            if prev.last_block_num >= first_block_num {
                return Err(SegmentCatalogError::OverlappingSegments {
                    prev_first: prev.first_block_num,
                    prev_last: prev.last_block_num,
                    next_first: first_block_num,
                    next_last: last_block_num,
                });
            }
        }
        if let Some(next) = self.segments.get(insert_pos)
            && last_block_num >= next.first_block_num
        {
            return Err(SegmentCatalogError::OverlappingSegments {
                prev_first: first_block_num,
                prev_last: last_block_num,
                next_first: next.first_block_num,
                next_last: next.last_block_num,
            });
        }

        let dst_log = self.segment_log_path(first_block_num, last_block_num);
        let dst_idx = self.segment_index_path(first_block_num, last_block_num);
        let advise_now = self.page_cache_evictor.advises_immediately();

        // 1. Flush active log and index durably.
        active_log_file.sync_all()?;
        record_durable_sync_for_test(&active_log_file);
        active_index_file.sync_all()?;
        if advise_now {
            advise_remaining_file(&active_log_file, remaining_seal, Some(&dst_log));
        }

        // 2. Explicitly close both handles BEFORE renaming (mandatory on Windows!).
        drop(active_log_file);
        drop(active_index_file);

        fs::create_dir_all(&self.config.retained_dir)?;

        // Evict any stale cached descriptors before rename.
        self.fd_cache.evict_path(active_log_path);
        self.fd_cache.evict_path(active_index_path);
        self.fd_cache.evict_path(&dst_log);
        self.fd_cache.evict_path(&dst_idx);

        // 3. Move `.log` FIRST, then `.index` SECOND.
        move_file_atomic_or_cross_fs_with_advice(active_log_path, &dst_log, advise_now)?;
        move_file_atomic_or_cross_fs_with_advice(active_index_path, &dst_idx, false)?;

        let log_bytes = fs::metadata(&dst_log)?.len();
        let index_bytes = fs::metadata(&dst_idx)?.len();
        let rotated = SegmentMeta {
            first_block_num,
            last_block_num,
            log_path: dst_log.clone(),
            index_path: dst_idx,
            log_bytes,
            index_bytes,
            has_index: true,
        };
        self.segments.insert(insert_pos, rotated.clone());
        if !advise_now {
            self.page_cache_evictor
                .record_sealed_file(dst_log, remaining_seal);
        }

        // 4. Enforce `max_retained_files` (evict oldest to `archive_dir` or unlink).
        let evicted = self.enforce_retention()?;
        Ok(RotationOutcome { rotated, evicted })
    }

    /// Evicts oldest retained segments until `self.segments.len() <= max_retained_files`.
    ///
    /// When `archive_dir` is `Some`, each evicted segment is moved (with `EXDEV` copy+sync+rename
    /// +unlink fallback) into `archive_dir`; when `None`, segment files are unlinked in `O(1)`.
    pub fn enforce_retention(&mut self) -> Result<Vec<EvictedSegment>, SegmentCatalogError> {
        let Some(max_retained) = self.config.max_retained_files else {
            return Ok(Vec::new());
        };
        let mut evicted = Vec::new();
        while self.segments.len() > max_retained {
            if let Some(item) = self.evict_oldest()? {
                evicted.push(item);
            } else {
                break;
            }
        }
        Ok(evicted)
    }

    /// Evicts the single oldest retained segment (archiving to `archive_dir` if configured, or
    /// unlinking in `O(1)` otherwise).
    pub fn evict_oldest(&mut self) -> Result<Option<EvictedSegment>, SegmentCatalogError> {
        if self.segments.is_empty() {
            return Ok(None);
        }
        let seg = self.segments[0].clone();
        let remaining_warm = self.page_cache_evictor.remove_path(&seg.log_path);

        // Always close cached handles BEFORE renaming or unlinking (mandatory on Windows!).
        self.fd_cache.evict_path(&seg.log_path);
        self.fd_cache.evict_path(&seg.index_path);

        let action = if let Some(archive_dir) = &self.config.archive_dir {
            fs::create_dir_all(archive_dir)?;
            let archive_log_path = archive_dir.join(format_segment_filename(
                &self.config.prefix,
                seg.first_block_num,
                seg.last_block_num,
                &self.config.log_ext,
            ));
            let advise_archive = self.page_cache_evictor.is_enabled();
            let move_method = move_file_atomic_or_cross_fs_with_advice(
                &seg.log_path,
                &archive_log_path,
                advise_archive,
            )?;
            if advise_archive
                && move_method == MoveMethod::AtomicRename
                && let Some(remaining) = remaining_warm
            {
                advise_remaining_path(&archive_log_path, remaining);
            }

            let archive_index_path = if seg.index_path.exists() {
                let dst_idx = archive_dir.join(format_segment_filename(
                    &self.config.prefix,
                    seg.first_block_num,
                    seg.last_block_num,
                    &self.config.idx_ext,
                ));
                move_file_atomic_or_cross_fs_with_advice(&seg.index_path, &dst_idx, false)?;
                Some(dst_idx)
            } else {
                None
            };
            EvictionAction::Archived {
                archive_log_path,
                archive_index_path,
                move_method,
            }
        } else {
            // Unlink `.log` first so a crash mid-unlink leaves only a harmless orphan `.index`.
            remove_file_if_exists(&seg.log_path)?;
            remove_file_if_exists(&seg.index_path)?;
            sync_dir(&self.config.retained_dir)?;
            EvictionAction::Unlinked
        };

        self.segments.remove(0);
        Ok(Some(EvictedSegment { meta: seg, action }))
    }

    /// Moves the newest retained segment back to `active_log_path` / `active_index_path` (for
    /// cross-stride rewind recovery when active files have already been closed and removed).
    pub fn unrotate_newest(
        &mut self,
        active_log_path: &Path,
        active_index_path: &Path,
    ) -> Result<Option<SegmentMeta>, SegmentCatalogError> {
        let Some(seg) = self.segments.last().cloned() else {
            return Ok(None);
        };
        let _ = self.page_cache_evictor.remove_path(&seg.log_path);
        self.fd_cache.evict_path(&seg.log_path);
        self.fd_cache.evict_path(&seg.index_path);
        self.fd_cache.evict_path(active_log_path);
        self.fd_cache.evict_path(active_index_path);

        move_file_atomic_or_cross_fs_with_advice(&seg.log_path, active_log_path, false)?;
        if seg.index_path.exists() {
            move_file_atomic_or_cross_fs_with_advice(&seg.index_path, active_index_path, false)?;
        }
        self.segments.pop();
        Ok(Some(seg))
    }
}

fn remove_file_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn segment_catalog_types_are_send_and_sync() {
        assert_send_sync::<DirLock>();
        assert_send_sync::<LruFdCache>();
        assert_send_sync::<SegmentCatalog>();
    }

    #[test]
    fn parse_segment_filename_strict_validation() {
        assert_eq!(
            parse_segment_filename("blocks-1-1000000.log", "blocks", "log"),
            Some((1, 1_000_000))
        );
        assert_eq!(
            parse_segment_filename("trace_history-101-200.index", "trace_history", "index"),
            Some((101, 200))
        );
        assert_eq!(
            parse_segment_filename("blocks-42-42.log", "blocks", "log"),
            Some((42, 42))
        );

        // Reject active names, wrong prefix/ext, inverted/zero ranges, junk chars.
        assert_eq!(parse_segment_filename("blocks.log", "blocks", "log"), None);
        assert_eq!(
            parse_segment_filename("blocks-0-100.log", "blocks", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("blocks-200-100.log", "blocks", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("blocks-1-100.index", "blocks", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("blocks-1-100-extra.log", "blocks", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename("blocks-+1-100.log", "blocks", "log"),
            None
        );
        assert_eq!(
            parse_segment_filename(".tmp.blocks-1-100.log.123.0", "blocks", "log"),
            None
        );
    }

    #[test]
    fn dir_lock_enforces_exclusive_mutual_exclusion_and_releases_on_drop() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let lock1 = DirLock::acquire(tmp.path()).expect("first lock succeeds");
        assert!(lock1.path().exists());

        // Second concurrent acquire on the same directory MUST fail with LockHeld.
        let err = DirLock::acquire(tmp.path()).expect_err("second lock must fail");
        assert!(matches!(err, SegmentCatalogError::LockHeld { .. }));

        // Dropping the first lock releases it cleanly so a subsequent acquire succeeds.
        drop(lock1);
        let lock2 = DirLock::acquire(tmp.path()).expect("re-acquire after drop succeeds");
        drop(lock2);
    }

    #[test]
    fn lru_fd_cache_strictly_caps_handles_across_120_segments_with_zero_leaks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut paths = Vec::new();
        for i in 0u32..120 {
            let p = tmp.path().join(format!("blocks-{}-{}.log", i + 1, i + 1));
            fs::write(&p, i.to_le_bytes()).unwrap();
            paths.push(p);
        }

        let cache = LruFdCache::new(DEFAULT_FD_CACHE_CAP);
        let cap = DEFAULT_FD_CACHE_CAP;
        assert_eq!(cache.capacity(), cap);

        // Open all 120 files sequentially: stay within the configured limit.
        for (i, p) in paths.iter().enumerate() {
            let fh = cache.get_or_open(p).unwrap();
            let mut buf = [0u8; 4];
            read_exact_at(&fh, 0, &mut buf).unwrap();
            assert_eq!(u32::from_le_bytes(buf), i as u32);
            assert!(cache.len() <= DEFAULT_FD_CACHE_CAP);
        }

        let st = cache.stats();
        assert_eq!(st.cached_handles, cap);
        assert_eq!(st.misses, 120);
        assert_eq!(st.evictions, (paths.len() - cap) as u64);

        // The most recent paths must be warm cache hits.
        for p in &paths[paths.len() - cap..] {
            let _ = cache.get_or_open(p).unwrap();
        }
        assert_eq!(cache.stats().hits, cap as u64);
        assert_eq!(cache.stats().cached_handles, cap);

        // Evicting a cached path allows immediate deletion even on Windows.
        assert!(cache.evict_path(&paths[119]));
        assert_eq!(cache.len(), cap - 1);
        fs::remove_file(&paths[119]).unwrap();
    }

    #[test]
    fn catalog_binary_search_overlap_rejection_and_orphan_detection() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // Create 3 non-overlapping segments (with a gap between 20 and 31, and seg 2 missing index).
        fs::write(tmp.path().join("blocks-1-10.log"), b"seg1").unwrap();
        fs::write(tmp.path().join("blocks-1-10.index"), vec![0u8; 80]).unwrap();
        fs::write(tmp.path().join("blocks-11-20.log"), b"seg2").unwrap();
        fs::write(tmp.path().join("blocks-31-40.log"), b"seg3").unwrap();
        fs::write(tmp.path().join("blocks-31-40.index"), vec![0u8; 80]).unwrap();

        let catalog = SegmentCatalog::open(SegmentCatalogConfig::spring_blocks(tmp.path()))
            .expect("open catalog");
        assert_eq!(catalog.len(), 3);
        assert_eq!(catalog.first_block_num(), Some(1));
        assert_eq!(catalog.last_block_num(), Some(40));
        assert_eq!(catalog.find_segment(0), None);
        assert_eq!(catalog.find_segment(1).unwrap().last_block_num, 10);
        assert_eq!(catalog.find_segment(10).unwrap().first_block_num, 1);
        assert_eq!(catalog.find_segment(15).unwrap().first_block_num, 11);
        assert_eq!(catalog.find_segment(25), None); // gap
        assert_eq!(catalog.find_segment(31).unwrap().last_block_num, 40);
        assert_eq!(catalog.find_segment(41), None);

        let orphans = catalog.orphan_log_segments();
        assert_eq!(orphans.len(), 1);
        assert_eq!(orphans[0].first_block_num, 11);

        // Inject an overlapping segment and confirm rescan fails closed.
        fs::write(tmp.path().join("blocks-20-25.log"), b"overlap").unwrap();
        let err = SegmentCatalog::open(SegmentCatalogConfig::spring_blocks(tmp.path()))
            .expect_err("overlap must be rejected");
        assert!(matches!(
            err,
            SegmentCatalogError::OverlappingSegments {
                prev_first: 11,
                prev_last: 20,
                next_first: 20,
                next_last: 25,
            }
        ));
    }

    #[test]
    fn windows_safe_rotation_archival_pruning_and_cross_fs_fallback() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_dir = tmp.path().join("blocks");
        let retained_dir = base_dir.join("retained");
        let archive_dir = tmp.path().join("cold_archive");
        fs::create_dir_all(&base_dir).unwrap();

        let mut cfg = SegmentCatalogConfig::spring_blocks(&base_dir);
        cfg.retained_dir = retained_dir.clone();
        cfg.archive_dir = Some(archive_dir.clone());
        cfg.stride = 5;
        cfg.max_retained_files = Some(2);

        let mut catalog = SegmentCatalog::open(cfg).unwrap();
        let active_log = base_dir.join("blocks.log");
        let active_idx = base_dir.join("blocks.index");

        // Rotate 3 segments: segment 1 (1..=5) must be archived when segment 3 (11..=15) rotates.
        for seg_idx in 0u32..3 {
            let first = seg_idx * 5 + 1;
            let last = first + 4;
            let mut lf = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&active_log)
                .unwrap();
            let mut idxf = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&active_idx)
                .unwrap();
            lf.write_all(format!("log-{first}-{last}").as_bytes())
                .unwrap();
            idxf.write_all(format!("idx-{first}-{last}").as_bytes())
                .unwrap();

            // Warm cache on previous segment to verify eviction closes handles before archival.
            if let Some(oldest) = catalog.segments().first().cloned() {
                let _ = catalog.open_segment_log(&oldest).unwrap();
                let _ = catalog.open_segment_index(&oldest).unwrap();
            }

            let out = catalog
                .rotate_active_files(lf, idxf, &active_log, &active_idx, first, last)
                .unwrap();
            assert_eq!(out.rotated.first_block_num, first);
            assert_eq!(out.rotated.last_block_num, last);
            assert!(!active_log.exists());
            assert!(!active_idx.exists());
            if seg_idx < 2 {
                assert!(out.evicted.is_empty());
            } else {
                assert_eq!(out.evicted.len(), 1);
                assert_eq!(out.evicted[0].meta.first_block_num, 1);
                assert!(matches!(
                    out.evicted[0].action,
                    EvictionAction::Archived { .. }
                ));
            }
        }

        assert_eq!(catalog.len(), 2);
        assert_eq!(catalog.first_block_num(), Some(6));
        assert_eq!(catalog.last_block_num(), Some(15));
        assert!(archive_dir.join("blocks-1-5.log").exists());
        assert!(archive_dir.join("blocks-1-5.index").exists());
        assert!(!retained_dir.join("blocks-1-5.log").exists());

        // Explicitly exercise the cross-filesystem copy -> sync -> rename -> unlink fallback.
        let src_xdev = tmp.path().join("xdev_src.log");
        let dst_xdev = archive_dir.join("xdev_dst.log");
        fs::write(&src_xdev, b"cross-fs-durable-payload").unwrap();
        let pinned = File::open(&src_xdev).unwrap();
        copy_sync_rename_unlink(&src_xdev, &dst_xdev).unwrap();
        assert!(!src_xdev.exists());
        assert_eq!(fs::read(&dst_xdev).unwrap(), b"cross-fs-durable-payload");
        fs::write(&src_xdev, b"new segment").unwrap();
        let mut prefix = [0; 5];
        read_exact_at(&pinned, 0, &mut prefix).unwrap();
        assert_eq!(&prefix, b"cross");
        // Confirm zero leftover `.tmp.*` files in archive_dir.
        for entry in fs::read_dir(&archive_dir).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!name.starts_with(".tmp."), "leftover temp file: {name}");
        }
    }

    #[test]
    fn unlink_eviction_when_archive_dir_is_none_and_unrotate_newest() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut cfg = SegmentCatalogConfig::spring_blocks(tmp.path());
        cfg.archive_dir = None;
        cfg.stride = 4;
        cfg.max_retained_files = Some(1);

        let mut catalog = SegmentCatalog::open(cfg).unwrap();
        let active_log = tmp.path().join("blocks.log");
        let active_idx = tmp.path().join("blocks.index");

        for seg_idx in 0u32..2 {
            let first = seg_idx * 4 + 1;
            let last = first + 3;
            let mut lf = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&active_log)
                .unwrap();
            let mut idxf = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&active_idx)
                .unwrap();
            lf.write_all(format!("payload-{first}").as_bytes()).unwrap();
            idxf.write_all(&[0u8; 32]).unwrap();
            let out = catalog
                .rotate_active_files(lf, idxf, &active_log, &active_idx, first, last)
                .unwrap();
            if seg_idx == 1 {
                assert_eq!(out.evicted.len(), 1);
                assert!(matches!(out.evicted[0].action, EvictionAction::Unlinked));
            }
        }

        assert!(!tmp.path().join("blocks-1-4.log").exists());
        assert!(!tmp.path().join("blocks-1-4.index").exists());
        assert!(tmp.path().join("blocks-5-8.log").exists());

        // Unrotate newest segment back to active files.
        let unrotated = catalog
            .unrotate_newest(&active_log, &active_idx)
            .unwrap()
            .expect("segment unrotated");
        assert_eq!(unrotated.first_block_num, 5);
        assert!(catalog.is_empty());
        assert_eq!(fs::read(&active_log).unwrap(), b"payload-5");
        assert!(active_idx.exists());
    }

    #[test]
    fn segment_catalog_page_cache_advice_recency_window_and_cross_fs_copy() {
        use crate::page_cache::{
            durable_sync_count_for_path_for_test, file_identity_of_path, reset_advice_log_for_test,
            take_advice_log_for_test,
        };

        let make_active = |active_log: &Path, active_idx: &Path, tag: u32| -> (File, File) {
            let mut lf = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(active_log)
                .unwrap();
            let mut idxf = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(active_idx)
                .unwrap();
            lf.write_all(format!("seg-{tag}").as_bytes()).unwrap();
            idxf.write_all(&[0u8; 32]).unwrap();
            (lf, idxf)
        };

        // 1. N = 0: advises data file immediately post-sync (tiny .index skipped).
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = SegmentCatalogConfig::spring_blocks(tmp.path());
            cfg.stride = 4;
            cfg.page_cache = SealedPageCachePolicy::immediate();
            let mut catalog = SegmentCatalog::open(cfg).unwrap();
            let active_log = tmp.path().join("blocks.log");
            let active_idx = tmp.path().join("blocks.index");

            reset_advice_log_for_test();
            let (lf, idxf) = make_active(&active_log, &active_idx, 1);
            let syncs_before = durable_sync_count_for_path_for_test(&active_log);
            catalog
                .rotate_active_files(lf, idxf, &active_log, &active_idx, 1, 4)
                .unwrap();
            let log = take_advice_log_for_test();
            assert_eq!(log.len(), 1);
            assert_eq!(
                log[0].file_id,
                file_identity_of_path(&tmp.path().join("blocks-1-4.log"))
            );
            assert_eq!(log[0].file_sync_count, syncs_before + 1);
        }

        // 2. N = 2: holds 2 newest sealed segments warm, advises seg 1 when seg 3 rotates,
        //    and unrotating seg 3 back to active never advises it.
        {
            let tmp = tempfile::tempdir().unwrap();
            let mut cfg = SegmentCatalogConfig::spring_blocks(tmp.path());
            cfg.stride = 4;
            cfg.page_cache = SealedPageCachePolicy::enabled();
            let mut catalog = SegmentCatalog::open(cfg).unwrap();
            let active_log = tmp.path().join("blocks.log");
            let active_idx = tmp.path().join("blocks.index");

            reset_advice_log_for_test();
            for seg_idx in 0u32..2 {
                let first = seg_idx * 4 + 1;
                let last = first + 3;
                let (lf, idxf) = make_active(&active_log, &active_idx, seg_idx + 1);
                catalog
                    .rotate_active_files(lf, idxf, &active_log, &active_idx, first, last)
                    .unwrap();
            }
            assert!(take_advice_log_for_test().is_empty());

            let (lf3, idxf3) = make_active(&active_log, &active_idx, 3);
            catalog
                .rotate_active_files(lf3, idxf3, &active_log, &active_idx, 9, 12)
                .unwrap();
            let log3 = take_advice_log_for_test();
            assert_eq!(log3.len(), 1);
            assert_eq!(
                log3[0].file_id,
                file_identity_of_path(&tmp.path().join("blocks-1-4.log"))
            );

            // Unrotate seg 3 back to active: must not advise active files.
            catalog.unrotate_newest(&active_log, &active_idx).unwrap();
            assert!(take_advice_log_for_test().is_empty());
        }

        // 3. Cross-FS archive copy with advice enabled advises destination and source post-sync.
        {
            let tmp = tempfile::tempdir().unwrap();
            let src = tmp.path().join("blocks-1-4.log");
            let dst = tmp.path().join("archive").join("blocks-1-4.log");
            fs::write(&src, b"cross-fs-archive-data").unwrap();
            let src_id = file_identity_of_path(&src);

            reset_advice_log_for_test();
            copy_sync_rename_unlink_with_advice(&src, &dst, true).unwrap();
            let log = take_advice_log_for_test();
            assert_eq!(log.len(), 2);
            assert_eq!(log[0].file_id, file_identity_of_path(&dst));
            assert_eq!(log[1].file_id, src_id);
            assert_eq!(
                log[0].file_sync_count, 1,
                "destination temp file must be durably synced before advising"
            );
        }
    }
}

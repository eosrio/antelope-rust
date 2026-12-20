//! Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction for durably synced block-log and
//! SHiP segment data files.
//!
//! # Safety & Durability Invariants
//!
//! - **Opt-in (default OFF):** [`DEFAULT_EVICT_SEALED_PAGE_CACHE`] is `false` so eviction never
//!   activates silently without explicit operator configuration.
//! - **Zero `unsafe`:** Delegates directly to `rustix::fs::fadvise` on Linux (`#[cfg(target_os =
//!   "linux")]`). Compiles to a true zero-syscall no-op on non-Linux production builds.
//! - **Post-durable-sync only:** Callers must only invoke these helpers **after** `sync_data()` or
//!   `sync_all()` has succeeded:
//!   - **Active data files:** [`ActivePrefixEvictor`] incrementally advises only the already-synced,
//!     page-aligned immutable prefix behind the warm tip window (`keep_recent_page_cache_bytes`,
//!     default `64 MiB`), keeping page 0 (file header / preamble) warm until rotation.
//!   - **Sealed data files:** On rotation (when `keep_recent_sealed_segments == 0`) or once a
//!     sealed segment ages past `keep_recent_sealed_segments` (default `2`), advises **only** the
//!     remaining unadvised suffix (`<= keep_recent_page_cache_bytes`, plus the tiny header page),
//!     avoiding multi-GB whole-file `fadvise` stalls under the writer lock.
//!   - **Cold cross-filesystem archive copies:** Advised post-`sync_all()` before closing handles.
//!   - **Never advised:** `*_tip.wal`, tiny index files (`.zidx` / `.index`), MDBX/redb state
//!     databases, and in-progress snapshots are strictly untouched.
//! - **Fail-open:** Any `open` or `fadvise` error (such as `ESPIPE` on a pipe/FIFO or `EINVAL` on
//!   an unsupported filesystem) is logged at `tracing::debug!` and ignored. Advice never returns
//!   an error or alters write/sync behavior.

use std::collections::VecDeque;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Default enable switch for Linux page-cache eviction (`false` = opt-in).
pub const DEFAULT_EVICT_SEALED_PAGE_CACHE: bool = false;

/// Default number of most recently sealed archive segments per store kept warm in Linux page cache
/// before advising their remaining suffix (`2`).
pub const DEFAULT_KEEP_RECENT_SEALED_SEGMENTS: usize = 2;

/// Default trailing byte window at the tip of an active block-log or SHiP data file kept warm in
/// Linux page cache (`64 MiB`) so SHiP clients reading recent history behind tip avoid cold disk
/// reads.
pub const DEFAULT_KEEP_RECENT_PAGE_CACHE_BYTES: u64 = 64 * 1024 * 1024;

/// Minimum allowed operator-configured value for `[storage].keep_recent_page_cache_bytes`
/// (`1 MiB`), preventing misconfiguration from evicting the live tip working set.
pub const MIN_KEEP_RECENT_PAGE_CACHE_BYTES: u64 = 1024 * 1024;

/// Page-alignment granularity (`4 KiB`) used to align incremental active-prefix advice ranges so
/// partial pages overlapping the file header or warm tip window are never evicted prematurely.
pub const PAGE_CACHE_ALIGN_BYTES: u64 = 4096;

/// Policy governing best-effort Linux `POSIX_FADV_DONTNEED` advice on durably synced block-log
/// and SHiP data files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedPageCachePolicy {
    /// Enable `POSIX_FADV_DONTNEED` eviction on durably synced active-segment prefixes (past
    /// `keep_recent_page_cache_bytes`), sealed archive segments (past
    /// `keep_recent_sealed_segments`), and cold cross-filesystem archive copies.
    ///
    /// Default: `false` (opt-in; compiled zero-syscall no-op on non-Linux targets).
    pub evict_sealed_page_cache: bool,
    /// Number of newest sealed segments per store retained warm in OS page cache before advising
    /// their remaining suffix (`0` advises immediately upon seal after `sync_all()`; default `2`).
    pub keep_recent_sealed_segments: usize,
    /// Trailing byte window at the tip of each active data file kept warm in Linux page cache
    /// before incrementally advising older synced pages (default `64 MiB`, config floor `1 MiB`).
    pub keep_recent_page_cache_bytes: u64,
}

impl Default for SealedPageCachePolicy {
    fn default() -> Self {
        Self::disabled()
    }
}

impl SealedPageCachePolicy {
    /// Returns a policy with Linux page-cache eviction disabled (the safe default everywhere).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            evict_sealed_page_cache: DEFAULT_EVICT_SEALED_PAGE_CACHE,
            keep_recent_sealed_segments: DEFAULT_KEEP_RECENT_SEALED_SEGMENTS,
            keep_recent_page_cache_bytes: DEFAULT_KEEP_RECENT_PAGE_CACHE_BYTES,
        }
    }

    /// Returns an enabled policy using default recency windows (`2` sealed segments, `64 MiB`
    /// active tip tail).
    #[must_use]
    pub const fn enabled() -> Self {
        Self {
            evict_sealed_page_cache: true,
            keep_recent_sealed_segments: DEFAULT_KEEP_RECENT_SEALED_SEGMENTS,
            keep_recent_page_cache_bytes: DEFAULT_KEEP_RECENT_PAGE_CACHE_BYTES,
        }
    }

    /// Returns an enabled policy advising the remaining sealed suffix immediately on seal
    /// (`keep_recent_sealed_segments = 0`, `keep_recent_page_cache_bytes = 64 MiB`).
    #[must_use]
    pub const fn immediate() -> Self {
        Self {
            evict_sealed_page_cache: true,
            keep_recent_sealed_segments: 0,
            keep_recent_page_cache_bytes: DEFAULT_KEEP_RECENT_PAGE_CACHE_BYTES,
        }
    }

    /// Returns `true` when eviction is enabled and `keep_recent_sealed_segments == 0`, meaning
    /// the remaining unadvised suffix can be advised immediately after `sync_all()` on seal.
    #[must_use]
    pub const fn advises_immediately(self) -> bool {
        self.evict_sealed_page_cache && self.keep_recent_sealed_segments == 0
    }

    /// Test-only constructor allowing small active tail windows (below the `1 MiB` operator config
    /// floor) so unit tests can exercise incremental synced-prefix eviction on compact fixtures.
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn enabled_with_tail_for_test(
        keep_recent_sealed_segments: usize,
        keep_recent_page_cache_bytes: u64,
    ) -> Self {
        Self {
            evict_sealed_page_cache: true,
            keep_recent_sealed_segments,
            keep_recent_page_cache_bytes,
        }
    }
}

/// Rounds `bytes` up to the next multiple of [`PAGE_CACHE_ALIGN_BYTES`] (`0` stays `0`).
#[must_use]
pub(crate) const fn align_up_page(bytes: u64) -> u64 {
    if bytes == 0 {
        0
    } else {
        bytes.saturating_add(PAGE_CACHE_ALIGN_BYTES - 1) & !(PAGE_CACHE_ALIGN_BYTES - 1)
    }
}

/// Rounds `bytes` down to a multiple of [`PAGE_CACHE_ALIGN_BYTES`].
#[must_use]
const fn align_down_page(bytes: u64) -> u64 {
    bytes & !(PAGE_CACHE_ALIGN_BYTES - 1)
}

/// Unadvised byte range remaining in a segment data file when it is sealed after incremental
/// active-prefix eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RemainingSealRange {
    /// Protected leading header/preamble region (`[0 .. protected_prefix)`) kept warm while active.
    pub(crate) protected_prefix: u64,
    /// Offset where incremental active-prefix advice stopped (`>= protected_prefix`).
    /// When `suffix_offset <= protected_prefix`, no prefix was advised yet and `(0, 0)` covers the
    /// whole (small) file in one call; otherwise only `[0 .. protected_prefix)` (if non-zero) and
    /// `[suffix_offset .. EOF)` remain to be advised.
    pub(crate) suffix_offset: u64,
}

impl RemainingSealRange {
    /// Covers the entire file `(0, 0)` (used when no incremental prefix advice ran prior to seal).
    #[must_use]
    pub(crate) const fn whole_file() -> Self {
        Self {
            protected_prefix: 0,
            suffix_offset: 0,
        }
    }

    /// Reconstructs a bounded remaining seal range for a pre-existing sealed file discovered on
    /// store reopen, covering only the protected header page (if any) plus the trailing
    /// `<= tail_window_bytes` suffix so post-restart FIFO eviction never triggers a multi-GB
    /// whole-file `fadvise` under the writer lock.
    #[must_use]
    pub(crate) const fn bounded_for_existing_file(
        file_len: u64,
        protected_prefix_bytes: u64,
        tail_window_bytes: u64,
    ) -> Self {
        let protected_prefix = align_up_page(protected_prefix_bytes);
        let raw_suffix = align_down_page(file_len.saturating_sub(tail_window_bytes));
        let suffix_offset = if raw_suffix > protected_prefix {
            raw_suffix
        } else {
            protected_prefix
        };
        Self {
            protected_prefix,
            suffix_offset,
        }
    }
}

/// Advises Linux (`POSIX_FADV_DONTNEED`) that cached pages for `[offset, offset + len)` (`len == 0`
/// means through EOF) of a durably synced data file are no longer needed.
///
/// Best-effort: logs any error at `tracing::debug!` and ignores it. Compiled zero-syscall no-op
/// on non-Linux production builds.
pub fn advise_dontneed_file(file: &File, offset: u64, len: u64, path_hint: Option<&Path>) {
    #[cfg(test)]
    record_advice_for_test(file, offset, len, path_hint);

    #[cfg(target_os = "linux")]
    {
        use std::num::NonZeroU64;
        if let Err(err) = rustix::fs::fadvise(
            file,
            offset,
            NonZeroU64::new(len),
            rustix::fs::Advice::DontNeed,
        ) {
            tracing::debug!(
                path = ?path_hint,
                offset,
                len,
                error = %err,
                "POSIX_FADV_DONTNEED advice ignored"
            );
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (file, offset, len, path_hint);
    }
}

/// Advises ONLY the remaining unadvised bytes (`remaining`) of an open, durably synced file.
pub(crate) fn advise_remaining_file(
    file: &File,
    remaining: RemainingSealRange,
    path_hint: Option<&Path>,
) {
    if remaining.suffix_offset > remaining.protected_prefix {
        if remaining.protected_prefix > 0 {
            advise_dontneed_file(file, 0, remaining.protected_prefix, path_hint);
        }
        advise_dontneed_file(file, remaining.suffix_offset, 0, path_hint);
    } else {
        advise_dontneed_file(file, 0, 0, path_hint);
    }
}

/// Opens `path` read-only on Linux and advises `POSIX_FADV_DONTNEED` over `remaining`, logging any
/// open or `fadvise` failure at `tracing::debug!` and ignoring it.
///
/// On non-Linux production builds this is a true zero-syscall no-op (does not even call
/// `File::open`).
pub(crate) fn advise_remaining_path(path: &Path, remaining: RemainingSealRange) {
    #[cfg(target_os = "linux")]
    {
        match File::open(path) {
            Ok(file) => advise_remaining_file(&file, remaining, Some(path)),
            Err(err) => {
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "skipping POSIX_FADV_DONTNEED: could not open sealed segment read-only"
                );
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        #[cfg(test)]
        {
            if let Ok(file) = File::open(path) {
                advise_remaining_file(&file, remaining, Some(path));
            }
        }
        #[cfg(not(test))]
        {
            let _ = (path, remaining);
        }
    }
}

/// Opens `path` read-only on Linux and advises `POSIX_FADV_DONTNEED` across the full file
/// (`offset = 0`, `len = 0`), logging any open or `fadvise` failure at `tracing::debug!` and
/// ignoring it.
///
/// Compiled zero-syscall no-op on non-Linux production builds.
pub fn advise_dontneed_path(path: &Path) {
    advise_remaining_path(path, RemainingSealRange::whole_file());
}

/// Lock-free tracker for incremental `POSIX_FADV_DONTNEED` range advice over the already-synced,
/// immutable prefix of an active segment data file.
///
/// Uses `AtomicU64` so both `&self` (`sync_all`) and `&mut self` (`append` / `commit_chunk` /
/// `rotate` / `truncate` / `unrotate`) can advance, clamp, or reset the watermark cleanly.
#[derive(Debug)]
pub(crate) struct ActivePrefixEvictor {
    policy: SealedPageCachePolicy,
    protected_prefix: AtomicU64,
    advised_end: AtomicU64,
}

impl ActivePrefixEvictor {
    /// Creates a tracker protecting `[0 .. align_up_page(protected_prefix_bytes))` while active.
    #[must_use]
    pub(crate) fn new(policy: SealedPageCachePolicy, protected_prefix_bytes: u64) -> Self {
        let protected = align_up_page(protected_prefix_bytes);
        Self {
            policy,
            protected_prefix: AtomicU64::new(protected),
            advised_end: AtomicU64::new(protected),
        }
    }

    /// Returns `true` when active-prefix page-cache eviction is enabled.
    #[must_use]
    pub(crate) const fn is_enabled(&self) -> bool {
        self.policy.evict_sealed_page_cache
    }

    /// Updates the protected leading prefix (e.g. when a new active Spring `blocks.log` preamble
    /// is created) and resets `advised_end` to match.
    pub(crate) fn reset_with_protected_prefix(&self, protected_prefix_bytes: u64) {
        let protected = align_up_page(protected_prefix_bytes);
        self.protected_prefix.store(protected, Ordering::Release);
        self.advised_end.store(protected, Ordering::Release);
    }

    /// Resets the watermark back to `protected_prefix` (for fresh active files or unrotation).
    pub(crate) fn reset(&self) {
        let protected = self.protected_prefix.load(Ordering::Acquire);
        self.advised_end.store(protected, Ordering::Release);
    }

    /// Clamps `advised_end` down after truncating an active data file to `new_len` bytes.
    pub(crate) fn clamp_on_truncate(&self, new_len: u64) {
        let protected = self.protected_prefix.load(Ordering::Acquire);
        let floor = align_down_page(new_len).max(protected);
        let mut current = self.advised_end.load(Ordering::Acquire);
        while current > floor {
            match self.advised_end.compare_exchange_weak(
                current,
                floor,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
    }

    /// Incrementally advises `[advised_end .. align_down_page(synced_len - tail_window))` **after**
    /// `file` has been durably synced through `synced_len`.
    pub(crate) fn advise_synced_prefix(
        &self,
        file: &File,
        synced_len: u64,
        path_hint: Option<&Path>,
    ) {
        if !self.policy.evict_sealed_page_cache {
            return;
        }
        let target_end =
            align_down_page(synced_len.saturating_sub(self.policy.keep_recent_page_cache_bytes));
        let protected = self.protected_prefix.load(Ordering::Acquire);
        if target_end <= protected {
            return;
        }
        loop {
            let prev = self.advised_end.load(Ordering::Acquire);
            let start = prev.max(protected);
            if target_end <= start {
                return;
            }
            if self
                .advised_end
                .compare_exchange_weak(prev, target_end, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                advise_dontneed_file(file, start, target_end - start, path_hint);
                return;
            }
        }
    }

    /// Returns the remaining unadvised byte range at segment seal time.
    #[must_use]
    pub(crate) fn remaining_range_for_seal(&self) -> RemainingSealRange {
        let protected = self.protected_prefix.load(Ordering::Acquire);
        let advised = self.advised_end.load(Ordering::Acquire).max(protected);
        RemainingSealRange {
            protected_prefix: protected,
            suffix_offset: advised,
        }
    }
}

#[derive(Debug, Clone)]
struct QueuedSealedFile {
    path: PathBuf,
    remaining: RemainingSealRange,
}

/// Per-store bounded FIFO keeping the newest `keep_recent_sealed_segments` sealed archive segment
/// data files warm in OS page cache and advising only their remaining unadvised suffix once they
/// age past the window.
#[derive(Debug, Clone)]
pub(crate) struct SealedSegmentEvictor {
    policy: SealedPageCachePolicy,
    /// Front = oldest still-warm sealed data file; Back = most recently sealed data file.
    recent: VecDeque<QueuedSealedFile>,
}

impl SealedSegmentEvictor {
    /// Creates an empty evictor configured with `policy`.
    #[must_use]
    pub(crate) fn new(policy: SealedPageCachePolicy) -> Self {
        let initial_cap = if policy.evict_sealed_page_cache {
            policy.keep_recent_sealed_segments.min(16)
        } else {
            0
        };
        Self {
            policy,
            recent: VecDeque::with_capacity(initial_cap),
        }
    }

    /// Returns `true` when page-cache eviction is enabled.
    #[must_use]
    pub(crate) const fn is_enabled(&self) -> bool {
        self.policy.evict_sealed_page_cache
    }

    /// Returns `true` when eviction is enabled and `keep_recent_sealed_segments == 0`.
    #[must_use]
    pub(crate) const fn advises_immediately(&self) -> bool {
        self.policy.advises_immediately()
    }

    /// Seeds the FIFO with the newest `min(entries.len(), keep_recent_sealed_segments)`
    /// pre-existing sealed data files discovered at store open without issuing any I/O.
    ///
    /// Each `(path, file_len)` entry is paired with a bounded [`RemainingSealRange`] computed from
    /// `file_len`, `protected_prefix_bytes`, and `policy.keep_recent_page_cache_bytes` so post-open
    /// FIFO eviction advises at most the header page plus the trailing tail window (never a
    /// multi-GB whole-file `fadvise`).
    pub(crate) fn seed_existing<I>(&mut self, entries: I, protected_prefix_bytes: u64)
    where
        I: IntoIterator<Item = (PathBuf, u64)>,
    {
        self.recent.clear();
        if !self.policy.evict_sealed_page_cache || self.policy.keep_recent_sealed_segments == 0 {
            return;
        }
        let keep = self.policy.keep_recent_sealed_segments;
        let tail = self.policy.keep_recent_page_cache_bytes;
        for (path, file_len) in entries {
            if self.recent.len() == keep {
                self.recent.pop_front();
            }
            self.recent.push_back(QueuedSealedFile {
                path,
                remaining: RemainingSealRange::bounded_for_existing_file(
                    file_len,
                    protected_prefix_bytes,
                    tail,
                ),
            });
        }
    }

    /// Records a newly sealed segment data file (after durable `sync_all()` and rotation).
    ///
    /// - If eviction is disabled, does nothing.
    /// - If `keep_recent_sealed_segments == 0`, advises `remaining` immediately.
    /// - Otherwise pushes the entry onto the bounded FIFO and advises any oldest entry pushed past
    ///   `keep_recent_sealed_segments`.
    pub(crate) fn record_sealed_file(&mut self, path: PathBuf, remaining: RemainingSealRange) {
        if !self.policy.evict_sealed_page_cache {
            return;
        }
        if self.policy.keep_recent_sealed_segments == 0 {
            advise_remaining_path(&path, remaining);
            return;
        }
        self.recent.push_back(QueuedSealedFile { path, remaining });
        while self.recent.len() > self.policy.keep_recent_sealed_segments {
            if let Some(evicted) = self.recent.pop_front() {
                advise_remaining_path(&evicted.path, evicted.remaining);
            }
        }
    }

    /// Removes any queued entry matching `path` (for retention eviction, unlink, or fork-rewind
    /// unrotation back to active). Returns the removed entry's [`RemainingSealRange`] if it was
    /// still queued warm in the FIFO.
    pub(crate) fn remove_path(&mut self, path: &Path) -> Option<RemainingSealRange> {
        let pos = self
            .recent
            .iter()
            .position(|queued| queued.path.as_path() == path)?;
        self.recent.remove(pos).map(|entry| entry.remaining)
    }

    /// Clears all queued entries without issuing any advice.
    pub(crate) fn clear(&mut self) {
        self.recent.clear();
    }
}

/// Real OS file identity captured from an open `&File` handle in tests (independent of any
/// caller-supplied path string, and invariant across appends, truncates, and renames).
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum FileIdentity {
    #[cfg(unix)]
    Unix { dev: u64, ino: u64 },
    #[cfg(windows)]
    Windows { creation_time: u64, is_file: bool },
    #[cfg(not(any(unix, windows)))]
    Other { is_file: bool },
}

#[cfg(test)]
pub(crate) fn file_identity_of_file(file: &File) -> Option<FileIdentity> {
    let meta = file.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some(FileIdentity::Unix {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        Some(FileIdentity::Windows {
            creation_time: meta.creation_time(),
            is_file: meta.is_file(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        Some(FileIdentity::Other {
            is_file: meta.is_file(),
        })
    }
}

#[cfg(test)]
pub(crate) fn file_identity_of_path(path: &Path) -> Option<FileIdentity> {
    let file = File::open(path).ok()?;
    file_identity_of_file(&file)
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordedAdvice {
    /// Real OS identity read directly from the advised `File` descriptor.
    pub(crate) file_id: Option<FileIdentity>,
    /// Optional diagnostic path hint passed by the caller.
    pub(crate) path: Option<PathBuf>,
    /// Exact byte offset passed to `posix_fadvise`.
    pub(crate) offset: u64,
    /// Exact byte length passed to `posix_fadvise` (`0` = through EOF).
    pub(crate) len: u64,
    /// Per-file durable `sync_data`/`sync_all` count recorded for `file_id` at the moment advice
    /// was invoked (syncs on other files do not increment this counter).
    pub(crate) file_sync_count: u64,
}

#[cfg(test)]
thread_local! {
    static ADVICE_LOG: std::cell::RefCell<Vec<RecordedAdvice>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static DURABLE_SYNC_COUNTS: std::cell::RefCell<std::collections::HashMap<FileIdentity, u64>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// Records that a durable `sync_data()` / `sync_all()` just completed on `file` (keyed strictly
/// by that exact file's OS identity). Compiled away in non-test builds.
#[cfg(test)]
#[inline]
pub(crate) fn record_durable_sync_for_test(file: &File) {
    if let Some(id) = file_identity_of_file(file) {
        DURABLE_SYNC_COUNTS.with(|counts| {
            let mut map = counts.borrow_mut();
            let entry = map.entry(id).or_insert(0);
            *entry = entry.saturating_add(1);
        });
    }
}

#[cfg(not(test))]
#[inline]
pub(crate) fn record_durable_sync_for_test(_file: &File) {}

#[cfg(test)]
pub(crate) fn durable_sync_count_for_file_id_for_test(id: FileIdentity) -> u64 {
    DURABLE_SYNC_COUNTS.with(|counts| counts.borrow().get(&id).copied().unwrap_or(0))
}

#[cfg(test)]
pub(crate) fn durable_sync_count_for_path_for_test(path: &Path) -> u64 {
    file_identity_of_path(path).map_or(0, durable_sync_count_for_file_id_for_test)
}

#[cfg(test)]
fn record_advice_for_test(file: &File, offset: u64, len: u64, path_hint: Option<&Path>) {
    let file_id = file_identity_of_file(file);
    let file_sync_count = file_id.map_or(0, durable_sync_count_for_file_id_for_test);
    ADVICE_LOG.with(|log| {
        log.borrow_mut().push(RecordedAdvice {
            file_id,
            path: path_hint.map(Path::to_path_buf),
            offset,
            len,
            file_sync_count,
        });
    });
}

#[cfg(test)]
pub(crate) fn reset_advice_log_for_test() {
    ADVICE_LOG.with(|log| log.borrow_mut().clear());
    DURABLE_SYNC_COUNTS.with(|counts| counts.borrow_mut().clear());
}

#[cfg(test)]
pub(crate) fn take_advice_log_for_test() -> Vec<RecordedAdvice> {
    ADVICE_LOG.with(|log| std::mem::take(&mut *log.borrow_mut()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write as _;

    #[test]
    fn policy_defaults_disabled_and_constructors() {
        let def = SealedPageCachePolicy::default();
        assert!(!def.evict_sealed_page_cache);
        assert_eq!(
            def.keep_recent_sealed_segments,
            DEFAULT_KEEP_RECENT_SEALED_SEGMENTS
        );
        assert_eq!(
            def.keep_recent_page_cache_bytes,
            DEFAULT_KEEP_RECENT_PAGE_CACHE_BYTES
        );
        assert!(!def.advises_immediately());

        let en = SealedPageCachePolicy::enabled();
        assert!(en.evict_sealed_page_cache);
        assert_eq!(en.keep_recent_sealed_segments, 2);
        assert_eq!(en.keep_recent_page_cache_bytes, 64 * 1024 * 1024);
        assert!(!en.advises_immediately());

        let imm = SealedPageCachePolicy::immediate();
        assert!(imm.evict_sealed_page_cache);
        assert_eq!(imm.keep_recent_sealed_segments, 0);
        assert!(imm.advises_immediately());

        let dis = SealedPageCachePolicy::disabled();
        assert_eq!(dis, def);
    }

    #[test]
    fn active_prefix_evictor_advances_incrementally_preserves_header_and_tail_and_clamps() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("active.zblk");
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.write_all(&vec![0xAB; 32 * 1024]).unwrap();
        file.sync_all().unwrap();
        let expected_id = file_identity_of_file(&file);

        // Policy enabled with 8 KiB tail window and 32-byte header (protected to 4 KiB page 0).
        let policy = SealedPageCachePolicy::enabled_with_tail_for_test(2, 8 * 1024);
        let evictor = ActivePrefixEvictor::new(policy, 32);

        // Create a distinct sibling file whose syncs must NEVER bump `file`'s per-file sync count.
        let other_path = tmp.path().join("other.wal");
        let other_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&other_path)
            .unwrap();
        let other_id = file_identity_of_file(&other_file);
        #[cfg(unix)]
        assert_ne!(other_id, expected_id);
        record_durable_sync_for_test(&other_file);
        if other_id != expected_id {
            assert_eq!(durable_sync_count_for_path_for_test(&path), 0);
        }

        // 1. Below protected (4 KiB) + tail (8 KiB) = 12 KiB -> zero advice.
        reset_advice_log_for_test();
        record_durable_sync_for_test(&file);
        evictor.advise_synced_prefix(&file, 12 * 1024, Some(&path));
        assert!(take_advice_log_for_test().is_empty());

        // 2. Synced to 16 KiB + 500 B -> target aligns down to 8 KiB -> advises [4096, 8192).
        let syncs_before = durable_sync_count_for_path_for_test(&path);
        record_durable_sync_for_test(&file);
        evictor.advise_synced_prefix(&file, 16 * 1024 + 500, Some(&path));
        let log1 = take_advice_log_for_test();
        assert_eq!(log1.len(), 1);
        assert_eq!(log1[0].file_id, expected_id);
        assert_eq!(log1[0].offset, 4096);
        assert_eq!(log1[0].len, 4096);
        assert_eq!(log1[0].file_sync_count, syncs_before + 1);

        // 3. Repeat same synced_len -> zero redundant advice.
        evictor.advise_synced_prefix(&file, 16 * 1024 + 500, Some(&path));
        assert!(take_advice_log_for_test().is_empty());

        // 4. Synced to 28 KiB -> target 20 KiB -> advises contiguous delta [8192, 20480) (len 12288).
        record_durable_sync_for_test(&file);
        evictor.advise_synced_prefix(&file, 28 * 1024, Some(&path));
        let log2 = take_advice_log_for_test();
        assert_eq!(log2.len(), 1);
        assert_eq!(log2[0].offset, 8192);
        assert_eq!(log2[0].len, 12 * 1024);
        assert_eq!(log2[0].file_sync_count, syncs_before + 2);

        // 5. Remaining seal range only covers tiny header [0, 4096) + suffix [20480, EOF),
        //    never re-advising [4096, 20480).
        let remaining = evictor.remaining_range_for_seal();
        assert_eq!(
            remaining,
            RemainingSealRange {
                protected_prefix: 4096,
                suffix_offset: 20 * 1024,
            }
        );
        advise_remaining_file(&file, remaining, Some(&path));
        let seal_log = take_advice_log_for_test();
        assert_eq!(seal_log.len(), 2);
        assert_eq!(seal_log[0].offset, 0);
        assert_eq!(seal_log[0].len, 4096);
        assert_eq!(seal_log[1].offset, 20 * 1024);
        assert_eq!(seal_log[1].len, 0);

        // 6. Truncate clamp brings advised_end back down so future re-growth is advised cleanly.
        evictor.clamp_on_truncate(10 * 1024);
        assert_eq!(
            evictor.remaining_range_for_seal().suffix_offset,
            8 * 1024,
            "clamped down to page-aligned 8 KiB"
        );
        evictor.reset();
        assert_eq!(evictor.remaining_range_for_seal().suffix_offset, 4096);
    }

    #[test]
    fn evictor_respects_disabled_immediate_and_recency_window() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let make_file = |idx: u32| -> PathBuf {
            let data = tmp.path().join(format!("seg-{idx}.data"));
            fs::write(&data, format!("sealed-data-{idx}").as_bytes()).unwrap();
            data
        };

        // 1. Disabled: never advises regardless of segment count.
        reset_advice_log_for_test();
        let mut disabled = SealedSegmentEvictor::new(SealedPageCachePolicy::disabled());
        for i in 1..=5 {
            disabled.record_sealed_file(make_file(i), RemainingSealRange::whole_file());
        }
        assert!(take_advice_log_for_test().is_empty());

        // 2. N = 0: advises every segment immediately upon seal with matching FileIdentity.
        reset_advice_log_for_test();
        let mut immediate = SealedSegmentEvictor::new(SealedPageCachePolicy::immediate());
        let p1 = make_file(10);
        let p1_id = file_identity_of_path(&p1);
        immediate.record_sealed_file(p1.clone(), RemainingSealRange::whole_file());
        let log = take_advice_log_for_test();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].file_id, p1_id);
        assert_eq!(log[0].offset, 0);
        assert_eq!(log[0].len, 0);

        // 3. N = 2: holds 2 newest sealed segments warm and advises segment 1 when segment 3 seals.
        reset_advice_log_for_test();
        let mut windowed = SealedSegmentEvictor::new(SealedPageCachePolicy::enabled());
        let s1 = make_file(1);
        let s2 = make_file(2);
        let s3 = make_file(3);
        let s4 = make_file(4);

        windowed.record_sealed_file(s1.clone(), RemainingSealRange::whole_file());
        assert!(take_advice_log_for_test().is_empty());

        windowed.record_sealed_file(s2.clone(), RemainingSealRange::whole_file());
        assert!(take_advice_log_for_test().is_empty());

        windowed.record_sealed_file(s3.clone(), RemainingSealRange::whole_file());
        let log3 = take_advice_log_for_test();
        assert_eq!(log3.len(), 1);
        assert_eq!(log3[0].file_id, file_identity_of_path(&s1));

        windowed.record_sealed_file(s4.clone(), RemainingSealRange::whole_file());
        let log4 = take_advice_log_for_test();
        assert_eq!(log4.len(), 1);
        assert_eq!(log4[0].file_id, file_identity_of_path(&s2));

        // 4. Removing a warm segment (e.g. unrotation or unlink) prevents future advice on it.
        assert!(windowed.remove_path(&s3).is_some());
        assert!(windowed.remove_path(&s3).is_none());
        let s5 = make_file(5);
        windowed.record_sealed_file(s5, RemainingSealRange::whole_file());
        assert!(
            take_advice_log_for_test().is_empty(),
            "queue now holds [s4, s5], so neither should be evicted yet"
        );
        let s6 = make_file(6);
        windowed.record_sealed_file(s6, RemainingSealRange::whole_file());
        let log6 = take_advice_log_for_test();
        assert_eq!(log6.len(), 1);
        assert_eq!(log6[0].file_id, file_identity_of_path(&s4));
    }

    #[test]
    fn seed_existing_does_zero_io_and_evicts_bounded_range_on_next_seal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let make = |idx: u32, len: usize| -> (PathBuf, u64) {
            let p = tmp.path().join(format!("seed-{idx}.log"));
            fs::write(&p, vec![idx as u8; len]).unwrap();
            (p, len as u64)
        };
        let s1 = make(1, 32 * 1024);
        let s2 = make(2, 32 * 1024);
        let s3 = make(3, 4 * 1024);
        let s4 = make(4, 32 * 1024);

        reset_advice_log_for_test();
        let mut evictor = SealedSegmentEvictor::new(
            SealedPageCachePolicy::enabled_with_tail_for_test(2, 8 * 1024),
        );
        evictor.seed_existing([s1, s2.clone(), s3], 32);
        assert!(
            take_advice_log_for_test().is_empty(),
            "seeding existing segments on open must not issue advice"
        );

        // Next seal evicts `s2` (32 KiB) using its bounded range: header [0, 4096) + suffix [24576, EOF).
        evictor.record_sealed_file(s4.0, RemainingSealRange::whole_file());
        let log = take_advice_log_for_test();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].file_id, file_identity_of_path(&s2.0));
        assert_eq!(log[0].offset, 0);
        assert_eq!(log[0].len, PAGE_CACHE_ALIGN_BYTES);
        assert_eq!(log[1].file_id, file_identity_of_path(&s2.0));
        assert_eq!(log[1].offset, 24 * 1024);
        assert_eq!(log[1].len, 0);
    }

    #[test]
    fn unsupported_fd_and_missing_path_fail_open_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("does-not-exist.zblk");

        // 1. Missing path must fail open cleanly (debug-logged and ignored).
        reset_advice_log_for_test();
        advise_dontneed_path(&missing);
        assert!(take_advice_log_for_test().is_empty());

        // 2. Pipe fd: on Linux `posix_fadvise` returns `ESPIPE`; helper must ignore it cleanly.
        let (pipe_reader, _pipe_writer) = std::io::pipe().expect("create OS pipe");
        #[cfg(unix)]
        let pipe_file = File::from(std::os::fd::OwnedFd::from(pipe_reader));
        #[cfg(windows)]
        let pipe_file = File::from(std::os::windows::io::OwnedHandle::from(pipe_reader));

        #[cfg(target_os = "linux")]
        {
            let err = rustix::fs::fadvise(&pipe_file, 0, None, rustix::fs::Advice::DontNeed)
                .expect_err("Linux posix_fadvise on a pipe must return ESPIPE");
            assert_eq!(err, rustix::io::Errno::SPIPE);
        }

        // Must never panic or fail on an unsupported descriptor on any platform.
        reset_advice_log_for_test();
        advise_dontneed_file(&pipe_file, 0, 0, None);
        assert_eq!(take_advice_log_for_test().len(), 1);

        // 3. Invalid negative `loff_t` length (> i64::MAX): on Linux `ksys_fadvise64_64` checks
        //    `if (len < 0) return -EINVAL;`; helper must debug-log and ignore cleanly without
        //    panicking.
        let reg_path = tmp.path().join("invalid-len.zblk");
        fs::write(&reg_path, b"einval-fail-open").unwrap();
        let reg_file = File::open(&reg_path).unwrap();
        let invalid_len = (i64::MAX as u64) + 1;

        #[cfg(target_os = "linux")]
        {
            let err = rustix::fs::fadvise(
                &reg_file,
                0,
                std::num::NonZeroU64::new(invalid_len),
                rustix::fs::Advice::DontNeed,
            )
            .expect_err("Linux posix_fadvise with negative loff_t len must return EINVAL");
            assert_eq!(err, rustix::io::Errno::INVAL);
        }

        reset_advice_log_for_test();
        advise_dontneed_file(&reg_file, 0, invalid_len, Some(&reg_path));
        let log = take_advice_log_for_test();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].offset, 0);
        assert_eq!(log[0].len, invalid_len);
    }
}

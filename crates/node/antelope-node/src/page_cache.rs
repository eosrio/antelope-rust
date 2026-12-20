//! Best-effort Linux `POSIX_FADV_DONTNEED` page-cache eviction for durably synced, sealed
//! block-log and SHiP archive segments.
//!
//! # Safety & Durability Invariants
//!
//! - **Zero `unsafe`:** Delegates directly to `rustix::fs::fadvise` on Linux (`#[cfg(target_os =
//!   "linux")]`) and compiles to a no-op on non-Linux targets.
//! - **Sealed + post-sync only:** Callers must only invoke these helpers on sealed archive
//!   segments **after** `sync_all()` / `sync_data()` has succeeded, or on cold cross-filesystem
//!   archive copies after `sync_all()`. Active/open segments, WAL files (`*_tip.wal`), state
//!   database files (MDBX/redb), and in-progress snapshots are **never** advised.
//! - **Fail-open:** Any `open` or `fadvise` error (such as `ESPIPE` on a pipe/FIFO or `EINVAL` on
//!   an unsupported filesystem) is logged at `tracing::debug!` and ignored. Advice never returns
//!   an error or alters write/sync behavior.
//! - **Recency window:** [`SealedSegmentEvictor`] maintains a bounded per-store FIFO of the newest
//!   `keep_recent_sealed_segments` sealed segments so recent history behind chain tip remains warm
//!   in the OS page cache.

use std::collections::VecDeque;
use std::fs::File;
use std::path::{Path, PathBuf};

/// Default enable switch for sealed archive segment page-cache eviction (`true`).
pub const DEFAULT_EVICT_SEALED_PAGE_CACHE: bool = true;

/// Default number of most recently sealed archive segments per store kept warm in Linux page cache
/// before advising `POSIX_FADV_DONTNEED` (`2`).
pub const DEFAULT_KEEP_RECENT_SEALED_SEGMENTS: usize = 2;

/// Policy governing best-effort Linux `POSIX_FADV_DONTNEED` advice on sealed block-log and SHiP
/// archive segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedPageCachePolicy {
    /// Enable `POSIX_FADV_DONTNEED` eviction on sealed archive segments past the recency window
    /// (default `true`; compiled no-op on non-Linux targets).
    pub evict_sealed_page_cache: bool,
    /// Number of newest sealed segments per store retained warm in OS page cache before eviction
    /// (`0` advises immediately upon seal after `sync_all()`; default `2`).
    pub keep_recent_sealed_segments: usize,
}

impl Default for SealedPageCachePolicy {
    fn default() -> Self {
        Self {
            evict_sealed_page_cache: DEFAULT_EVICT_SEALED_PAGE_CACHE,
            keep_recent_sealed_segments: DEFAULT_KEEP_RECENT_SEALED_SEGMENTS,
        }
    }
}

impl SealedPageCachePolicy {
    /// Returns a policy with sealed-segment page-cache eviction disabled.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            evict_sealed_page_cache: false,
            keep_recent_sealed_segments: DEFAULT_KEEP_RECENT_SEALED_SEGMENTS,
        }
    }

    /// Returns a policy advising `POSIX_FADV_DONTNEED` immediately upon sealing (`N = 0`).
    #[must_use]
    pub const fn immediate() -> Self {
        Self {
            evict_sealed_page_cache: true,
            keep_recent_sealed_segments: 0,
        }
    }

    /// Returns `true` when eviction is enabled and `keep_recent_sealed_segments == 0`, meaning
    /// sealed handles can be advised immediately after `sync_all()` before closing them.
    #[must_use]
    pub const fn advises_immediately(self) -> bool {
        self.evict_sealed_page_cache && self.keep_recent_sealed_segments == 0
    }
}

/// Advises Linux (`POSIX_FADV_DONTNEED`) that cached pages for `[offset, offset + len)` (`len == 0`
/// means through EOF) of a durably synced sealed segment file are no longer needed.
///
/// Best-effort: logs any error at `tracing::debug!` and ignores it. Compiled no-op on non-Linux
/// targets.
pub fn advise_dontneed_file(file: &File, offset: u64, len: u64, path_hint: Option<&Path>) {
    #[cfg(test)]
    record_advice_for_test(path_hint, offset, len);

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

/// Opens `path` read-only and advises `POSIX_FADV_DONTNEED` across the full file (`offset = 0`,
/// `len = 0`), logging any open or `fadvise` failure at `tracing::debug!` and ignoring it.
pub fn advise_dontneed_path(path: &Path) {
    match File::open(path) {
        Ok(file) => advise_dontneed_file(&file, 0, 0, Some(path)),
        Err(err) => {
            tracing::debug!(
                path = %path.display(),
                error = %err,
                "skipping POSIX_FADV_DONTNEED: could not open sealed segment read-only"
            );
        }
    }
}

/// Per-store bounded FIFO keeping the newest `keep_recent_sealed_segments` sealed archive segments
/// warm in the OS page cache and advising `POSIX_FADV_DONTNEED` once a sealed segment ages past
/// the window.
#[derive(Debug, Clone)]
pub(crate) struct SealedSegmentEvictor {
    policy: SealedPageCachePolicy,
    /// Front = oldest still-warm sealed segment; Back = most recently sealed segment.
    recent: VecDeque<Vec<PathBuf>>,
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

    /// Returns `true` when sealed-segment page-cache eviction is enabled.
    #[must_use]
    pub(crate) const fn is_enabled(&self) -> bool {
        self.policy.evict_sealed_page_cache
    }

    /// Returns `true` when eviction is enabled and `keep_recent_sealed_segments == 0`.
    #[must_use]
    pub(crate) const fn advises_immediately(&self) -> bool {
        self.policy.advises_immediately()
    }

    /// Seeds the FIFO with the newest `min(groups.len(), keep_recent_sealed_segments)` pre-existing
    /// sealed segments discovered at store open without issuing any I/O.
    pub(crate) fn seed_existing<I>(&mut self, groups: I)
    where
        I: IntoIterator<Item = Vec<PathBuf>>,
    {
        self.recent.clear();
        if !self.policy.evict_sealed_page_cache || self.policy.keep_recent_sealed_segments == 0 {
            return;
        }
        let keep = self.policy.keep_recent_sealed_segments;
        for paths in groups {
            if paths.is_empty() {
                continue;
            }
            if self.recent.len() == keep {
                self.recent.pop_front();
            }
            self.recent.push_back(paths);
        }
    }

    /// Records a newly sealed segment's file paths (after durable `sync_all()` and rotation).
    ///
    /// - If eviction is disabled, does nothing.
    /// - If `keep_recent_sealed_segments == 0`, advises each path immediately.
    /// - Otherwise pushes `paths` onto the bounded FIFO and advises any oldest sealed segment(s)
    ///   pushed past `keep_recent_sealed_segments`.
    pub(crate) fn record_sealed_paths(&mut self, paths: Vec<PathBuf>) {
        if !self.policy.evict_sealed_page_cache || paths.is_empty() {
            return;
        }
        if self.policy.keep_recent_sealed_segments == 0 {
            for path in &paths {
                advise_dontneed_path(path);
            }
            return;
        }
        self.recent.push_back(paths);
        while self.recent.len() > self.policy.keep_recent_sealed_segments {
            if let Some(evicted_paths) = self.recent.pop_front() {
                for path in &evicted_paths {
                    advise_dontneed_path(path);
                }
            }
        }
    }

    /// Removes any queued entry containing any path in `paths` (for retention eviction, unlink,
    /// or fork-rewind unrotation back to active). Returns `true` if a still-warm entry was
    /// removed.
    pub(crate) fn remove_paths(&mut self, paths: &[&Path]) -> bool {
        if self.recent.is_empty() || paths.is_empty() {
            return false;
        }
        let before = self.recent.len();
        self.recent
            .retain(|group| !group.iter().any(|queued| paths.contains(&queued.as_path())));
        self.recent.len() < before
    }

    /// Clears all queued entries without issuing any advice.
    #[allow(dead_code)]
    pub(crate) fn clear(&mut self) {
        self.recent.clear();
    }
}

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecordedAdvice {
    pub(crate) path: Option<PathBuf>,
    pub(crate) offset: u64,
    pub(crate) len: u64,
}

#[cfg(test)]
thread_local! {
    static ADVICE_LOG: std::cell::RefCell<Vec<RecordedAdvice>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn record_advice_for_test(path_hint: Option<&Path>, offset: u64, len: u64) {
    ADVICE_LOG.with(|log| {
        log.borrow_mut().push(RecordedAdvice {
            path: path_hint.map(Path::to_path_buf),
            offset,
            len,
        });
    });
}

#[cfg(test)]
pub(crate) fn reset_advice_log_for_test() {
    ADVICE_LOG.with(|log| log.borrow_mut().clear());
}

#[cfg(test)]
pub(crate) fn take_advice_log_for_test() -> Vec<RecordedAdvice> {
    ADVICE_LOG.with(|log| std::mem::take(&mut *log.borrow_mut()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn policy_defaults_and_constructors() {
        let def = SealedPageCachePolicy::default();
        assert!(def.evict_sealed_page_cache);
        assert_eq!(
            def.keep_recent_sealed_segments,
            DEFAULT_KEEP_RECENT_SEALED_SEGMENTS
        );
        assert!(!def.advises_immediately());

        let imm = SealedPageCachePolicy::immediate();
        assert!(imm.evict_sealed_page_cache);
        assert_eq!(imm.keep_recent_sealed_segments, 0);
        assert!(imm.advises_immediately());

        let dis = SealedPageCachePolicy::disabled();
        assert!(!dis.evict_sealed_page_cache);
        assert!(!dis.advises_immediately());
    }

    #[test]
    fn evictor_respects_disabled_immediate_and_recency_window() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let make_pair = |idx: u32| -> Vec<PathBuf> {
            let data = tmp.path().join(format!("seg-{idx}.data"));
            let index = tmp.path().join(format!("seg-{idx}.idx"));
            fs::write(&data, b"sealed-data").unwrap();
            fs::write(&index, b"sealed-idx").unwrap();
            vec![data, index]
        };

        // 1. Disabled: never advises regardless of segment count.
        reset_advice_log_for_test();
        let mut disabled = SealedSegmentEvictor::new(SealedPageCachePolicy::disabled());
        for i in 1..=5 {
            disabled.record_sealed_paths(make_pair(i));
        }
        assert!(take_advice_log_for_test().is_empty());

        // 2. N = 0: advises every segment immediately upon seal.
        reset_advice_log_for_test();
        let mut immediate = SealedSegmentEvictor::new(SealedPageCachePolicy::immediate());
        let p1 = make_pair(10);
        immediate.record_sealed_paths(p1.clone());
        let log = take_advice_log_for_test();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].path.as_deref(), Some(p1[0].as_path()));
        assert_eq!(log[0].offset, 0);
        assert_eq!(log[0].len, 0);
        assert_eq!(log[1].path.as_deref(), Some(p1[1].as_path()));

        // 3. N = 2: holds 2 newest sealed segments warm and advises segment 1 when segment 3 seals.
        reset_advice_log_for_test();
        let mut windowed = SealedSegmentEvictor::new(SealedPageCachePolicy {
            evict_sealed_page_cache: true,
            keep_recent_sealed_segments: 2,
        });
        let s1 = make_pair(1);
        let s2 = make_pair(2);
        let s3 = make_pair(3);
        let s4 = make_pair(4);

        windowed.record_sealed_paths(s1.clone());
        assert!(take_advice_log_for_test().is_empty());

        windowed.record_sealed_paths(s2.clone());
        assert!(take_advice_log_for_test().is_empty());

        windowed.record_sealed_paths(s3.clone());
        let log3 = take_advice_log_for_test();
        assert_eq!(log3.len(), 2);
        assert_eq!(log3[0].path.as_deref(), Some(s1[0].as_path()));
        assert_eq!(log3[1].path.as_deref(), Some(s1[1].as_path()));

        windowed.record_sealed_paths(s4.clone());
        let log4 = take_advice_log_for_test();
        assert_eq!(log4.len(), 2);
        assert_eq!(log4[0].path.as_deref(), Some(s2[0].as_path()));
        assert_eq!(log4[1].path.as_deref(), Some(s2[1].as_path()));

        // 4. Removing a warm segment (e.g. unrotation or unlink) prevents future advice on it.
        assert!(windowed.remove_paths(&[s3[0].as_path()]));
        assert!(!windowed.remove_paths(&[s3[0].as_path()]));
        let s5 = make_pair(5);
        windowed.record_sealed_paths(s5.clone());
        assert!(
            take_advice_log_for_test().is_empty(),
            "queue now holds [s4, s5], so neither should be evicted yet"
        );
        let s6 = make_pair(6);
        windowed.record_sealed_paths(s6);
        let log6 = take_advice_log_for_test();
        assert_eq!(log6.len(), 2);
        assert_eq!(log6[0].path.as_deref(), Some(s4[0].as_path()));
        assert_eq!(log6[1].path.as_deref(), Some(s4[1].as_path()));
    }

    #[test]
    fn seed_existing_does_zero_io_and_evicts_oldest_on_next_seal() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let make = |idx: u32| -> Vec<PathBuf> {
            let p = tmp.path().join(format!("seed-{idx}.log"));
            fs::write(&p, b"data").unwrap();
            vec![p]
        };
        let s1 = make(1);
        let s2 = make(2);
        let s3 = make(3);
        let s4 = make(4);

        reset_advice_log_for_test();
        let mut evictor = SealedSegmentEvictor::new(SealedPageCachePolicy {
            evict_sealed_page_cache: true,
            keep_recent_sealed_segments: 2,
        });
        evictor.seed_existing([s1, s2.clone(), s3.clone()]);
        assert!(
            take_advice_log_for_test().is_empty(),
            "seeding existing segments on open must not issue advice"
        );

        evictor.record_sealed_paths(s4);
        let log = take_advice_log_for_test();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].path.as_deref(), Some(s2[0].as_path()));
    }

    #[test]
    fn unsupported_fd_and_missing_path_fail_open_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing = tmp.path().join("does-not-exist.zblk");

        // Missing path must fail open cleanly (debug-logged and ignored).
        reset_advice_log_for_test();
        advise_dontneed_path(&missing);
        assert!(take_advice_log_for_test().is_empty());

        // Pipe fd: on Linux `posix_fadvise` returns `ESPIPE`; helper must ignore it cleanly.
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
    }
}

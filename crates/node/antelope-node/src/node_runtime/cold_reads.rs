//! Bound descriptor lifetimes across cache misses, rotation and retention.

use crate::block_log::{BlockLog, BlockLogError, PinnedBlock};
use std::sync::{Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

// Each lookup pins at most a data/index pair, including handles that have
// already left the bounded sealed-file caches. Leave headroom for writers.
pub(super) const MAX_READERS: usize = 8;
const WARN_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct ColdReads {
    active: Mutex<usize>,
    available: Condvar,
    failures: Mutex<Warnings>,
    #[cfg(test)]
    pub(super) on_wait: std::sync::OnceLock<std::sync::mpsc::Sender<()>>,
}

#[derive(Default)]
struct Warnings {
    last: Option<Instant>,
    suppressed: u64,
}

impl Warnings {
    fn record(&mut self, now: Instant) -> Option<u64> {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < WARN_INTERVAL)
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

struct Permit<'a>(&'a ColdReads);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *self
            .0
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) -= 1;
        self.0.available.notify_one();
    }
}

impl ColdReads {
    fn acquire(&self) -> Permit<'_> {
        let count = self
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut count = self
            .available
            .wait_while(count, |n| {
                let full = *n >= MAX_READERS;
                #[cfg(test)]
                if full && let Some(observer) = self.on_wait.get() {
                    let _ = observer.send(());
                }
                full
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *count += 1;
        Permit(self)
    }

    /// Synchronous callers wait *before* taking the log lock. Writers and
    /// reversible hits never acquire a permit. No slot spans an async yield.
    pub(super) fn lookup<T>(
        &self,
        log: &RwLock<BlockLog>,
        block_num: u32,
        read: impl FnOnce(PinnedBlock) -> Result<Option<T>, BlockLogError>,
    ) -> Option<T> {
        let (operation, error) = {
            let _permit = self.acquire();
            // End the guard before reading, decoding, or logging. In particular,
            // matching on log.read() directly would extend it across the match.
            let pinned = log
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pin_block(block_num);
            match pinned {
                Ok(None) => return None,
                Ok(Some(block)) => match read(block) {
                    Ok(result) => return result,
                    Err(error) => ("read", error),
                },
                Err(error) => ("pin", error),
            }
        };
        // BlockProvider returns Option. A retention gap or ID mismatch is an
        // ordinary miss; only storage failures reach the warning budget.
        let report = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(Instant::now());
        if let Some(suppressed) = report {
            tracing::warn!(block_num, operation, suppressed, %error, "finalized block log lookup failed");
        }
        None
    }

    #[cfg(test)]
    pub(super) fn failures(&self) -> (bool, u64) {
        let state = self.failures.lock().unwrap();
        (state.last.is_some(), state.suppressed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warnings_resume_with_suppressed_count() {
        let mut log = Warnings::default();
        let start = Instant::now();
        assert_eq!(log.record(start), Some(0));
        assert_eq!(log.record(start + WARN_INTERVAL / 2), None);
        assert_eq!(
            log.record(start + WARN_INTERVAL - Duration::from_millis(1)),
            None
        );
        assert_eq!(log.record(start + WARN_INTERVAL), Some(2));
        assert_eq!(log.record(start + WARN_INTERVAL * 2), Some(0));
    }
}

//! Periodic progress reporting for offline bulk commands (`blocks repack`, `ship repack`,
//! and `ship backfill`).
//!
//! Progress lines go to `stderr` so `stdout` stays clean for machine-readable `--json`
//! summaries. Reporting is observational only: it never changes output artifacts or results.

use std::io::Write;
use std::time::Duration;

/// Default cadence between periodic progress lines.
pub const DEFAULT_PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

/// Operation and pass named in a periodic progress line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgressKind {
    /// Block-log conversion pass.
    BlocksRepack,
    /// Block-log read-back verification pass.
    BlocksVerify,
    /// SHiP archive conversion pass.
    ShipRepack,
    /// SHiP archive read-back verification pass.
    ShipVerify,
    /// Offline SHiP replay/backfill pass.
    ShipBackfill,
}

impl ProgressKind {
    /// Human-readable label for the operation and pass.
    pub const fn label(self) -> &'static str {
        match self {
            Self::BlocksRepack => "blocks repack",
            Self::BlocksVerify => "blocks verify",
            Self::ShipRepack => "ship repack",
            Self::ShipVerify => "ship verify",
            Self::ShipBackfill => "ship backfill",
        }
    }
}

/// Output byte count and optional current compression ratio (`src / dst`, `> 1` means smaller).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProgressBytes {
    /// Destination storage bytes observed so far (including external `archive_dir` when used).
    pub written: u64,
    /// Current compression ratio, when known.
    pub ratio: Option<f64>,
}

type ProgressSink = Box<dyn FnMut(&str) + Send>;

/// Emits a progress line when a pass starts and then at most one per interval.
///
/// Throttling resets when the pass changes (`repack` to `verify`, or `backfill`), so each
/// pass reports its first completed block immediately and then on its own cadence.
pub struct ProgressReporter {
    interval: Duration,
    kind: Option<ProgressKind>,
    next_emit: Duration,
    disabled: bool,
    sink: Option<ProgressSink>,
}

impl ProgressReporter {
    /// Reporter that never emits (for programmatic callers and core-behavior tests).
    pub fn disabled() -> Self {
        Self {
            interval: DEFAULT_PROGRESS_INTERVAL,
            kind: None,
            next_emit: Duration::ZERO,
            disabled: true,
            sink: None,
        }
    }

    /// Reporter that writes one progress line per `interval` to stderr.
    ///
    /// Write failures (for example a closed pipe) are ignored so progress reporting can
    /// never abort a long-running conversion.
    pub fn stderr(interval: Duration) -> Self {
        Self::with_sink(interval, |line| {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "{line}");
        })
    }

    /// Reporter that sends each emitted line to a caller-provided sink.
    pub fn with_sink<F>(interval: Duration, sink: F) -> Self
    where
        F: FnMut(&str) + Send + 'static,
    {
        Self {
            interval,
            kind: None,
            next_emit: Duration::ZERO,
            disabled: false,
            sink: Some(Box::new(sink)),
        }
    }

    /// Emit an immediate status line through the same sink (for example before a long final sync).
    /// Does nothing when progress is disabled.
    pub fn note(&mut self, line: &str) {
        if self.disabled {
            return;
        }
        if let Some(sink) = self.sink.as_mut() {
            sink(line);
        }
    }

    /// Record progress after completing `block_num` in `range.0..=range.1`.
    ///
    /// `bytes` runs only when a line is actually due, so callers can measure destination
    /// storage on demand instead of paying for a directory walk on every block.
    pub fn record<F>(
        &mut self,
        kind: ProgressKind,
        block_num: u32,
        range: (u32, u32),
        elapsed: Duration,
        bytes: F,
    ) where
        F: FnOnce() -> Option<ProgressBytes>,
    {
        if self.disabled {
            return;
        }
        if self.kind != Some(kind) {
            self.kind = Some(kind);
            self.next_emit = Duration::ZERO;
        }
        if elapsed < self.next_emit {
            return;
        }
        let bytes = bytes();
        let line = format_progress_line(kind, block_num, range, elapsed, bytes);
        if let Some(sink) = self.sink.as_mut() {
            sink(&line);
        }
        self.next_emit = elapsed.saturating_add(self.interval);
    }
}

/// Formats one progress line.
///
/// The completion fraction is derived from the inclusive block range so sliced conversions
/// report percentage against the range actually being processed.
pub fn format_progress_line(
    kind: ProgressKind,
    block_num: u32,
    range: (u32, u32),
    elapsed: Duration,
    bytes: Option<ProgressBytes>,
) -> String {
    let (range_first, range_last) = range;
    let total = u64::from(range_last.saturating_sub(range_first)) + 1;
    let completed = u64::from(block_num.saturating_sub(range_first))
        .saturating_add(1)
        .min(total);
    let pct = (completed as f64) * 100.0 / (total as f64);
    let mut line = format!(
        "{}: {}/{} blocks ({:.1}%) at #{block_num} [{}..={}]",
        kind.label(),
        completed,
        total,
        pct,
        range_first,
        range_last
    );

    let elapsed_secs = elapsed.as_secs_f64();
    if elapsed_secs > 0.0 {
        let rate = completed as f64 / elapsed_secs;
        let remaining = total.saturating_sub(completed) as f64;
        let eta_secs = remaining / rate;
        line.push_str(&format!(
            " | {rate:.1} blocks/s | ETA {}",
            format_eta(eta_secs)
        ));
    } else {
        line.push_str(" | -- blocks/s | ETA --");
    }

    if let Some(bytes) = bytes {
        line.push_str(&format!(" | written {}", format_bytes(bytes.written)));
        if let Some(ratio) = bytes.ratio.filter(|ratio| ratio.is_finite()) {
            line.push_str(&format!(" | ratio {ratio:.2}x"));
        }
    }
    line
}

fn format_eta(seconds: f64) -> String {
    if !seconds.is_finite() {
        return "--".to_owned();
    }
    let secs = seconds.max(0.0).ceil() as u64;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{}s", secs / 60, secs % 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use super::*;

    fn capture(interval: Duration) -> (ProgressReporter, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let reporter = ProgressReporter::with_sink(interval, move |line| {
            sink.lock().expect("lock").push(line.to_owned());
        });
        (reporter, lines)
    }

    #[test]
    fn disabled_reporter_never_measures_or_emits() {
        let mut reporter = ProgressReporter::disabled();
        let measured = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&measured);
        reporter.record(
            ProgressKind::BlocksRepack,
            10,
            (1, 100),
            Duration::from_secs(60),
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Some(ProgressBytes {
                    written: 1,
                    ratio: None,
                })
            },
        );
        assert_eq!(measured.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn reporter_throttles_per_pass_and_lazily_measures_bytes() {
        let (mut reporter, lines) = capture(Duration::from_secs(5));
        let measured = Arc::new(AtomicUsize::new(0));
        let calls = Arc::clone(&measured);

        // First completed block of a pass emits immediately (bytes measured on emission).
        reporter.record(
            ProgressKind::BlocksRepack,
            10,
            (1, 100),
            Duration::from_secs(4),
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Some(ProgressBytes {
                    written: 1,
                    ratio: None,
                })
            },
        );
        assert_eq!(measured.load(Ordering::SeqCst), 1);
        assert_eq!(lines.lock().unwrap().len(), 1);

        // Next emission is due at 4s + 5s = 9s.
        reporter.record(
            ProgressKind::BlocksRepack,
            11,
            (1, 100),
            Duration::from_secs(9),
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                Some(ProgressBytes {
                    written: 2048,
                    ratio: Some(2.0),
                })
            },
        );
        assert_eq!(measured.load(Ordering::SeqCst), 2);
        assert_eq!(lines.lock().unwrap().len(), 2);

        // 10s is before 9s + 5s, so the line is throttled and the closure never runs.
        reporter.record(
            ProgressKind::BlocksRepack,
            12,
            (1, 100),
            Duration::from_secs(10),
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                None
            },
        );
        assert_eq!(measured.load(Ordering::SeqCst), 2);
        assert_eq!(lines.lock().unwrap().len(), 2);

        // A new pass emits its first block immediately and then uses its own cadence.
        reporter.record(
            ProgressKind::BlocksVerify,
            1,
            (1, 100),
            Duration::from_secs(4),
            || None,
        );
        assert_eq!(lines.lock().unwrap().len(), 3);
        reporter.record(
            ProgressKind::BlocksVerify,
            2,
            (1, 100),
            Duration::from_secs(5),
            || None,
        );
        assert_eq!(lines.lock().unwrap().len(), 3);
        let captured = lines.lock().unwrap();
        assert_eq!(captured.len(), 3);
        assert!(captured[0].starts_with("blocks repack:"));
        assert!(captured[1].starts_with("blocks repack:"));
        assert!(captured[2].starts_with("blocks verify:"));
    }

    #[test]
    fn progress_line_reports_range_percentage_rate_eta_bytes_and_ratio() {
        let line = format_progress_line(
            ProgressKind::BlocksRepack,
            150,
            (100, 199),
            Duration::from_secs(10),
            Some(ProgressBytes {
                written: 2048,
                ratio: Some(1.020833),
            }),
        );
        assert!(line.contains("51/100 blocks (51.0%)"), "{line}");
        assert!(line.contains("at #150 [100..=199]"), "{line}");
        assert!(line.contains("5.1 blocks/s"), "{line}");
        assert!(line.contains("ETA 10s"), "{line}");
        assert!(line.contains("written 2.0 KiB"), "{line}");
        assert!(line.contains("ratio 1.02x"), "{line}");
    }

    #[test]
    fn progress_line_without_bytes_or_ratio_ends_after_eta() {
        let line = format_progress_line(
            ProgressKind::ShipVerify,
            10,
            (1, 10),
            Duration::from_secs(2),
            None,
        );
        assert!(
            line.starts_with("ship verify: 10/10 blocks (100.0%)"),
            "{line}"
        );
        assert!(line.contains("5.0 blocks/s | ETA 0s"), "{line}");
        assert!(!line.contains("written"), "{line}");
        assert!(!line.contains("ratio"), "{line}");
    }

    #[test]
    fn progress_line_handles_zero_elapsed_and_human_units() {
        let zero = format_progress_line(
            ProgressKind::ShipBackfill,
            2,
            (1, 4),
            Duration::ZERO,
            Some(ProgressBytes {
                written: 1536,
                ratio: None,
            }),
        );
        assert!(zero.contains("-- blocks/s | ETA --"), "{zero}");
        assert!(zero.contains("written 1.5 KiB"), "{zero}");
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1024 * 1024 * 3 / 2), "1.5 MiB");
        assert_eq!(format_eta(61.2), "1m2s");
        assert_eq!(format_eta(3661.0), "1h1m");
    }

    #[test]
    fn non_finite_eta_and_ratio_degrade_gracefully() {
        let line = format_progress_line(
            ProgressKind::BlocksRepack,
            1,
            (1, 100),
            Duration::from_nanos(1),
            Some(ProgressBytes {
                written: 1024,
                ratio: Some(f64::INFINITY),
            }),
        );
        assert!(!line.contains("ratio"), "{line}");
        assert!(line.contains("blocks/s"), "{line}");
        assert_eq!(format_eta(f64::NAN), "--");
    }
}

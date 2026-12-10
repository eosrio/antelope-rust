//! Structured operator logging for `antelope-node`.
//!
//! Unifies all runtime lifecycle, sync status, block production, HA mesh, finalizer, and storage
//! events through `tracing` with:
//! - Three output formats (`[node].log_format`):
//!   - `"compact"` (default): concise UTC-millisecond human-readable lines with structured fields.
//!   - `"json"`: newline-delimited JSON for log shippers (Loki, Datadog, Vector, Elastic).
//!   - `"spring"`: Spring `nodeos`-compatible timestamp header and `Produced block` /
//!     `Received block` lines for drop-in compatibility with existing BP monitors and alert rules.
//! - Native cross-platform (Windows & Linux) rolling file output (`[node].log_file`) supporting
//!   daily/hourly rotation, size-based rotation, and bounded archive retention with zero `unsafe`
//!   code and close-before-rename Windows file safety.
//! - Per-round production summary tracking (`ProducerRoundLogTracker`) so normal operation logs
//!   one crisp summary per round (with per-block details at `DEBUG`, or at `INFO` when
//!   `log_produced_blocks = "block"` or `log_format = "spring"`).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::{FmtContext, MakeWriter};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;

/// Environment variable holding `tracing` filter directives (`RUST_LOG`).
pub const LOG_FILTER_ENV: &str = "RUST_LOG";

/// Default `tracing` filter when neither CLI, `RUST_LOG`, nor TOML `[node].log_filter` sets one.
///
/// Silences `libmdbx`'s repetitive `INFO` steady-meta sync messages while preserving all
/// `libmdbx` warnings/errors and all `antelope-node` `INFO` events.
pub const DEFAULT_LOG_FILTER: &str = "libmdbx=warn,info";

/// Default periodic live-status interval in seconds (`0` disables periodic heartbeats while
/// keeping state-transition and lifecycle logs active).
pub const DEFAULT_STATUS_INTERVAL_SECS: u64 = 5;

/// Default maximum active log file size in MiB before rotating (`0` disables size rotation).
pub const DEFAULT_LOG_MAX_SIZE_MB: u64 = 100;

/// Default maximum number of rotated archive files retained on disk (`0` keeps all archives).
pub const DEFAULT_LOG_MAX_FILES: usize = 14;

/// Output format for runtime operator logs (`[node].log_format`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Concise UTC millisecond timestamped lines with structured fields (default).
    #[default]
    Compact,
    /// Newline-delimited JSON objects for structured log aggregators.
    Json,
    /// Spring `nodeos`-compatible log headers and `Produced block` / `Received block` lines.
    Spring,
}

impl LogFormat {
    /// Stable lowercase identifier used in TOML, CLI, and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Json => "json",
            Self::Spring => "spring",
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Compact => 0,
            Self::Json => 1,
            Self::Spring => 2,
        }
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Json,
            2 => Self::Spring,
            _ => Self::Compact,
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogFormat {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "compact" => Ok(Self::Compact),
            "json" => Ok(Self::Json),
            "spring" => Ok(Self::Spring),
            other => {
                bail!("invalid log_format '{other}' (expected 'compact', 'json', or 'spring')")
            }
        }
    }
}

/// Time-based rolling schedule for `[node].log_file` (`[node].log_rotation`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogRotation {
    /// Rotate once per UTC calendar day (`YYYY-MM-DD`).
    #[default]
    Daily,
    /// Rotate once per UTC hour (`YYYY-MM-DDTHH`).
    Hourly,
    /// Disable time-based rotation (size-based rotation still applies when `log_max_size_mb > 0`).
    Never,
}

impl LogRotation {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Hourly => "hourly",
            Self::Never => "never",
        }
    }

    fn bucket_key(self, unix_ms: i64) -> Option<String> {
        let (year, month, day, hour, _, _, _) = unix_ms_to_utc_parts(unix_ms);
        match self {
            Self::Daily => Some(format!("{year:04}-{month:02}-{day:02}")),
            Self::Hourly => Some(format!("{year:04}-{month:02}-{day:02}T{hour:02}")),
            Self::Never => None,
        }
    }
}

impl fmt::Display for LogRotation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogRotation {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "daily" => Ok(Self::Daily),
            "hourly" => Ok(Self::Hourly),
            "never" => Ok(Self::Never),
            other => {
                bail!("invalid log_rotation '{other}' (expected 'daily', 'hourly', or 'never')")
            }
        }
    }
}

/// Verbosity mode for locally produced blocks (`[node].log_produced_blocks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProducedBlockLogMode {
    /// Emit one `INFO` summary per completed round and per-block details at `DEBUG`.
    Round,
    /// Emit every produced block at `INFO` (plus a round summary in `compact`/`json`).
    Block,
}

impl ProducedBlockLogMode {
    /// Default verbosity for `format`: `"block"` in Spring mode (matching `nodeos`), `"round"`
    /// in compact/JSON modes.
    #[must_use]
    pub const fn default_for(format: LogFormat) -> Self {
        match format {
            LogFormat::Spring => Self::Block,
            LogFormat::Compact | LogFormat::Json => Self::Round,
        }
    }

    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Round => "round",
            Self::Block => "block",
        }
    }

    const fn as_u8(self) -> u8 {
        match self {
            Self::Round => 0,
            Self::Block => 1,
        }
    }

    const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Block,
            _ => Self::Round,
        }
    }
}

impl fmt::Display for ProducedBlockLogMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ProducedBlockLogMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "round" => Ok(Self::Round),
            "block" => Ok(Self::Block),
            other => {
                bail!("invalid log_produced_blocks '{other}' (expected 'round' or 'block')")
            }
        }
    }
}

/// Resolved process logging configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogConfig {
    /// Output format (`compact`, `json`, or `spring`).
    pub format: LogFormat,
    /// Optional explicit `EnvFilter` directive string from CLI or TOML (CLI > `RUST_LOG` > TOML).
    pub filter: Option<String>,
    /// Optional path to a native rolling log file (teed alongside stderr).
    pub file: Option<PathBuf>,
    /// Time-based rolling cadence for `file`.
    pub rotation: LogRotation,
    /// Size threshold in MiB before rolling `file` (`0` disables size rotation).
    pub max_size_mb: u64,
    /// Maximum rotated archive files kept on disk (`0` disables pruning).
    pub max_files: usize,
    /// Periodic live-status log interval in seconds (`0` disables periodic heartbeats).
    pub status_interval_secs: u64,
    /// Whether locally produced blocks log once per round or once per block at `INFO`.
    pub produced_blocks: ProducedBlockLogMode,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Compact,
            filter: None,
            file: None,
            rotation: LogRotation::Daily,
            max_size_mb: DEFAULT_LOG_MAX_SIZE_MB,
            max_files: DEFAULT_LOG_MAX_FILES,
            status_interval_secs: DEFAULT_STATUS_INTERVAL_SECS,
            produced_blocks: ProducedBlockLogMode::Round,
        }
    }
}

static ACTIVE_LOG_FORMAT: AtomicU8 = AtomicU8::new(0);
static ACTIVE_PRODUCED_LOG_MODE: AtomicU8 = AtomicU8::new(0);

/// Returns the active process [`LogFormat`].
#[must_use]
pub fn active_log_format() -> LogFormat {
    LogFormat::from_u8(ACTIVE_LOG_FORMAT.load(Ordering::Relaxed))
}

/// Returns the active [`ProducedBlockLogMode`].
#[must_use]
pub fn active_produced_block_log_mode() -> ProducedBlockLogMode {
    ProducedBlockLogMode::from_u8(ACTIVE_PRODUCED_LOG_MODE.load(Ordering::Relaxed))
}

/// Sets the process-wide logging mode flags (also called automatically by
/// [`init_logging_with_config`]; exposed for deterministic tests).
pub fn set_active_log_modes(format: LogFormat, produced_blocks: ProducedBlockLogMode) {
    ACTIVE_LOG_FORMAT.store(format.as_u8(), Ordering::Relaxed);
    ACTIVE_PRODUCED_LOG_MODE.store(produced_blocks.as_u8(), Ordering::Relaxed);
}

/// Parses an operator log filter directive string, falling back to [`DEFAULT_LOG_FILTER`].
///
/// Returns `(filter, rejected_message)` when `raw` is non-empty but fails to parse.
#[must_use]
pub fn parse_log_filter(raw: Option<&str>) -> (EnvFilter, Option<String>) {
    match raw.map(str::trim).filter(|spec| !spec.is_empty()) {
        None => (EnvFilter::new(DEFAULT_LOG_FILTER), None),
        Some(spec) => match EnvFilter::try_new(spec) {
            Ok(filter) => (filter, None),
            Err(err) => (
                EnvFilter::new(DEFAULT_LOG_FILTER),
                Some(format!("{spec:?}: {err}")),
            ),
        },
    }
}

/// Resolves the effective log filter following precedence:
/// CLI `--log-filter` > `RUST_LOG` env > TOML `[node].log_filter` > [`DEFAULT_LOG_FILTER`].
#[must_use]
pub fn resolve_log_filter(
    cli_filter: Option<&str>,
    env_filter: Option<&str>,
    toml_filter: Option<&str>,
) -> (EnvFilter, Option<(&'static str, String)>) {
    let candidate = cli_filter
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| ("--log-filter", s))
        .or_else(|| {
            env_filter
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| (LOG_FILTER_ENV, s))
        })
        .or_else(|| {
            toml_filter
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| ("[node].log_filter", s))
        });

    match candidate {
        None => (EnvFilter::new(DEFAULT_LOG_FILTER), None),
        Some((source, spec)) => {
            let (filter, rejected) = parse_log_filter(Some(spec));
            (filter, rejected.map(|msg| (source, msg)))
        }
    }
}

/// Current Unix wall clock in milliseconds.
#[must_use]
pub fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Converts Unix milliseconds into `(year, month, day, hour, minute, second, millis)` in UTC
/// using Howard Hinnant's proleptic Gregorian civil-from-days algorithm.
#[must_use]
pub fn unix_ms_to_utc_parts(unix_ms: i64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let total_secs = unix_ms.div_euclid(1_000);
    let millis = unix_ms.rem_euclid(1_000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Civil date from days since 1970-01-01 (Howard Hinnant, public domain).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    (year, m as u32, d as u32, hour, minute, second, millis)
}

/// Formats `unix_ms` as UTC RFC 3339 with millisecond precision (`2026-12-10T03:15:05.002Z`).
#[must_use]
pub fn format_utc_ms(unix_ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = unix_ms_to_utc_parts(unix_ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Formats `unix_ms` as a Spring `nodeos` UTC timestamp (`2026-12-10T03:15:05.002`, no trailing `Z`).
#[must_use]
pub fn format_spring_timestamp_ms(unix_ms: i64) -> String {
    let (year, month, day, hour, minute, second, millis) = unix_ms_to_utc_parts(unix_ms);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}")
}

/// Formats `unix_us` (Antelope block timestamp in Unix microseconds) in Spring ISO-8601 style
/// (`2026-12-10T03:15:05.800`).
#[must_use]
pub fn format_spring_block_timestamp_us(unix_us: i64) -> String {
    format_spring_timestamp_ms(unix_us.div_euclid(1_000))
}

/// Custom `tracing_subscriber` millisecond UTC timer for compact human-readable logs.
#[derive(Debug, Clone, Copy, Default)]
pub struct UtcMillisTimer;

impl tracing_subscriber::fmt::time::FormatTime for UtcMillisTimer {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        w.write_str(&format_utc_ms(current_unix_ms()))
    }
}

/// Custom `tracing_subscriber` event formatter for [`LogFormat::Compact`]:
///
/// `2026-12-10T03:15:05.002Z  INFO node: LIVE #6525475 lib=#6525473 +5.0 blk/s ...`
///
/// Curated operator summary lines (`LIVE`, `IDLE`, `PROD`, `READY`, `CONFIG`, `STOP`, `VOTE`,
/// `WITNESS READY`) already embed all human-relevant values in their message text; omitting the
/// redundant trailing `key=value` fields keeps compact operator logs crisp while [`LogFormat::Json`]
/// continues emitting every typed structured field.
#[derive(Debug, Clone, Copy, Default)]
pub struct CompactEventFormatter {
    ansi: bool,
}

impl CompactEventFormatter {
    const fn new(ansi: bool) -> Self {
        Self { ansi }
    }
}

fn is_self_contained_operator_message(msg: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "LIVE ",
        "IDLE ",
        "PROD ",
        "READY ",
        "CONFIG ",
        "STOP ",
        "VOTE ",
        "WITNESS READY ",
    ];
    PREFIXES.iter().any(|p| msg.starts_with(p))
}

impl<S, N> FormatEvent<S, N> for CompactEventFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let meta = event.metadata();
        let ts = format_utc_ms(current_unix_ms());
        let level = *meta.level();
        let target = meta.target();

        let mut visitor = SpringFieldVisitor::new();
        event.record(&mut visitor);

        if self.ansi {
            let level_color = match level {
                Level::ERROR => "\x1b[31m",
                Level::WARN => "\x1b[33m",
                Level::INFO => "\x1b[32m",
                Level::DEBUG => "\x1b[34m",
                Level::TRACE => "\x1b[35m",
            };
            write!(
                writer,
                "\x1b[2m{ts}\x1b[0m {level_color}{level:>5}\x1b[0m \x1b[2m{target}:\x1b[0m "
            )?;
        } else {
            write!(writer, "{ts} {level:>5} {target}: ")?;
        }

        if let Some(msg) = &visitor.message {
            writer.write_str(msg)?;
        }
        let suppress_fields = visitor
            .message
            .as_deref()
            .is_some_and(is_self_contained_operator_message);
        if !suppress_fields && !visitor.fields.is_empty() {
            let mut first = visitor.message.is_none();
            for (k, v) in &visitor.fields {
                if !first {
                    writer.write_char(' ')?;
                }
                first = false;
                write!(writer, "{k}={v}")?;
            }
        }
        writeln!(writer)
    }
}

/// Custom `tracing_subscriber` event formatter producing Spring `nodeos`-compatible log lines:
///
/// `info  2026-12-10T03:15:05.002 antelope  producer             ] Produced block ...`
#[derive(Debug, Clone, Copy, Default)]
pub struct SpringEventFormatter;

struct SpringFieldVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl SpringFieldVisitor {
    fn new() -> Self {
        Self {
            message: None,
            fields: Vec::new(),
        }
    }
}

impl tracing::field::Visit for SpringFieldVisitor {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields
                .push((field.name().to_owned(), value.to_owned()));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        let rendered = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(rendered);
        } else {
            self.fields.push((field.name().to_owned(), rendered));
        }
    }
}

impl<S, N> FormatEvent<S, N> for SpringEventFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let meta = event.metadata();
        let level_tag = match *meta.level() {
            Level::ERROR => "error",
            Level::WARN => "warn ",
            Level::INFO => "info ",
            Level::DEBUG => "debug",
            Level::TRACE => "trace",
        };
        let ts = format_spring_timestamp_ms(current_unix_ms());
        let short_target = meta.target().rsplit("::").next().unwrap_or(meta.target());

        let mut visitor = SpringFieldVisitor::new();
        event.record(&mut visitor);

        write!(writer, "{level_tag} {ts} antelope  {short_target:<20} ] ")?;
        if let Some(msg) = &visitor.message {
            writer.write_str(msg)?;
        }
        // In Spring mode, `Produced block` / `Received block` messages already embed their
        // canonical Spring fields inline; avoid duplicating extra key=value tails on those two
        // lines while keeping structured fields visible on all other events.
        let is_canonical_spring_line = visitor
            .message
            .as_deref()
            .is_some_and(|m| m.starts_with("Produced block ") || m.starts_with("Received block "));
        if !is_canonical_spring_line && !visitor.fields.is_empty() {
            let mut first = visitor.message.is_none();
            for (k, v) in &visitor.fields {
                if !first {
                    writer.write_char(' ')?;
                }
                first = false;
                write!(writer, "{k}={v}")?;
            }
        }
        writeln!(writer)
    }
}

/// Configuration for [`RollingFileWriter`].
#[derive(Debug, Clone)]
pub struct RollingFileConfig {
    /// Active log file path (e.g., `C:/antelope/alcor-testnet/logs/antelope-node.log`).
    pub path: PathBuf,
    /// Time-based rolling cadence.
    pub rotation: LogRotation,
    /// Maximum size in bytes before rolling (`0` disables size-based rotation).
    pub max_size_bytes: u64,
    /// Maximum number of rotated archive files kept on disk (`0` disables pruning).
    pub max_files: usize,
}

type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;

struct RollingFileInner {
    cfg: RollingFileConfig,
    clock: ClockFn,
    current_bucket: Option<String>,
    current_bytes: u64,
    writer: Option<BufWriter<File>>,
}

impl RollingFileInner {
    fn open(cfg: RollingFileConfig, clock: ClockFn) -> Result<Self> {
        if cfg.path.as_os_str().is_empty() {
            bail!("log_file path cannot be empty");
        }
        if let Some(parent) = cfg.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating log directory '{}'", parent.display()))?;
        }
        let now_ms = (clock)();
        let bucket = cfg.rotation.bucket_key(now_ms);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&cfg.path)
            .with_context(|| format!("failed opening log file '{}'", cfg.path.display()))?;
        let current_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);

        Ok(Self {
            cfg,
            clock,
            current_bucket: bucket,
            current_bytes,
            writer: Some(BufWriter::new(file)),
        })
    }

    fn maybe_rotate(&mut self, incoming_len: usize) -> io::Result<()> {
        let now_ms = (self.clock)();
        let new_bucket = self.cfg.rotation.bucket_key(now_ms);
        let time_rolled = self.current_bucket != new_bucket && self.current_bytes > 0;
        let size_rolled = self.cfg.max_size_bytes > 0
            && self.current_bytes > 0
            && self.current_bytes.saturating_add(incoming_len as u64) > self.cfg.max_size_bytes;

        if !time_rolled && !size_rolled {
            if self.current_bucket != new_bucket {
                self.current_bucket = new_bucket;
            }
            return Ok(());
        }

        // Flush and DROP the active handle BEFORE renaming (mandatory on Windows).
        if let Some(mut w) = self.writer.take() {
            let _ = w.flush();
        }

        let archive_tag = self.current_bucket.clone().unwrap_or_else(|| {
            let (y, mo, d, h, mi, s, _) = unix_ms_to_utc_parts(now_ms);
            format!("{y:04}-{mo:02}-{d:02}T{h:02}{mi:02}{s:02}")
        });
        let archive_path = self.next_archive_path(&archive_tag);
        if self.cfg.path.exists() {
            fs::rename(&self.cfg.path, &archive_path)?;
        }

        let fresh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.cfg.path)?;
        self.writer = Some(BufWriter::new(fresh));
        self.current_bytes = 0;
        self.current_bucket = new_bucket;

        if self.cfg.max_files > 0 {
            self.prune_old_archives();
        }
        Ok(())
    }

    fn stem_and_ext(&self) -> (String, String) {
        let file_name = self
            .cfg
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("antelope-node.log");
        match file_name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
                (stem.to_owned(), format!(".{ext}"))
            }
            _ => (file_name.to_owned(), String::new()),
        }
    }

    fn next_archive_path(&self, tag: &str) -> PathBuf {
        let dir = self
            .cfg
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (stem, ext) = self.stem_and_ext();

        let base = dir.join(format!("{stem}.{tag}{ext}"));
        if !base.exists() {
            return base;
        }
        for seq in 1u32..=9999 {
            let candidate = dir.join(format!("{stem}.{tag}.{seq:03}{ext}"));
            if !candidate.exists() {
                return candidate;
            }
        }
        dir.join(format!("{stem}.{tag}.overflow{ext}"))
    }

    fn prune_old_archives(&self) {
        let dir = self
            .cfg
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (stem, ext) = self.stem_and_ext();
        let prefix = format!("{stem}.");
        let active_name = self
            .cfg
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");

        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut archives: Vec<((String, u32), PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name == active_name {
                continue;
            }
            if !name.starts_with(&prefix) || !name.ends_with(&ext) {
                continue;
            }
            let middle = &name[prefix.len()..name.len().saturating_sub(ext.len())];
            // Only prune files whose rotated suffix starts with a 4-digit year (`YYYY-...`)
            // so unrelated files sharing the stem prefix are never touched.
            if middle.len() >= 5
                && middle.as_bytes()[..4].iter().all(u8::is_ascii_digit)
                && middle.as_bytes()[4] == b'-'
            {
                let sort_key = match middle.rsplit_once('.') {
                    Some((base_tag, seq_str))
                        if !seq_str.is_empty() && seq_str.bytes().all(|b| b.is_ascii_digit()) =>
                    {
                        (
                            base_tag.to_owned(),
                            seq_str.parse::<u32>().unwrap_or(u32::MAX),
                        )
                    }
                    _ => (middle.to_owned(), 0),
                };
                archives.push((sort_key, path));
            }
        }
        // `(base_tag, seq)` sorts base archive (`seq = 0`) before `.001` (`seq = 1`), `.002`, etc.
        archives.sort_by(|a, b| a.0.cmp(&b.0));
        if archives.len() > self.cfg.max_files {
            let remove_count = archives.len() - self.cfg.max_files;
            for (_, old_path) in archives.into_iter().take(remove_count) {
                let _ = fs::remove_file(old_path);
            }
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.maybe_rotate(buf.len())?;
        if self.writer.is_none() {
            let fresh = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.cfg.path)?;
            self.writer = Some(BufWriter::new(fresh));
        }
        if let Some(w) = self.writer.as_mut() {
            w.write_all(buf)?;
            w.flush()?;
            self.current_bytes = self.current_bytes.saturating_add(buf.len() as u64);
        }
        Ok(buf.len())
    }
}

/// Thread-safe native rolling log file writer implementing [`MakeWriter`].
#[derive(Clone)]
pub struct RollingFileWriter {
    inner: Arc<Mutex<RollingFileInner>>,
}

impl RollingFileWriter {
    /// Opens (creating parent directories if needed) a rolling log file using the system wall clock.
    pub fn open(cfg: RollingFileConfig) -> Result<Self> {
        Self::open_with_clock(cfg, Arc::new(current_unix_ms))
    }

    /// Opens a rolling log file with an injected UTC-millisecond clock (for deterministic tests).
    pub fn open_with_clock(cfg: RollingFileConfig, clock: ClockFn) -> Result<Self> {
        let inner = RollingFileInner::open(cfg, clock)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
        })
    }
}

/// Per-event write guard returned by [`RollingFileWriter`].
pub struct RollingFileGuard {
    inner: Arc<Mutex<RollingFileInner>>,
}

impl Write for RollingFileGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.write_bytes(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(w) = guard.writer.as_mut() {
            w.flush()?;
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for RollingFileWriter {
    type Writer = RollingFileGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RollingFileGuard {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Builds a `tracing` subscriber for a single writer and format (used by unit tests and
/// `antelope-node` CLI commands).
pub fn build_single_writer_subscriber<W>(
    format: LogFormat,
    filter: EnvFilter,
    writer: W,
    ansi: bool,
) -> Box<dyn Subscriber + Send + Sync>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    match format {
        LogFormat::Compact => Box::new(
            tracing_subscriber::registry().with(filter).with(
                tracing_subscriber::fmt::layer()
                    .event_format(CompactEventFormatter::new(ansi))
                    .with_writer(writer)
                    .with_ansi(ansi),
            ),
        ),
        LogFormat::Json => Box::new(
            tracing_subscriber::registry().with(filter).with(
                tracing_subscriber::fmt::layer()
                    .with_timer(UtcMillisTimer)
                    .with_writer(writer)
                    .with_ansi(false)
                    .json()
                    .flatten_event(true),
            ),
        ),
        LogFormat::Spring => Box::new(
            tracing_subscriber::registry().with(filter).with(
                tracing_subscriber::fmt::layer()
                    .event_format(SpringEventFormatter)
                    .with_writer(writer)
                    .with_ansi(false),
            ),
        ),
    }
}

/// Builds a dual-sink `tracing` subscriber teeing to both `stderr_writer` (ANSI-configurable) and
/// `file_writer` (always ANSI-free).
pub fn build_dual_writer_subscriber<W1, W2>(
    format: LogFormat,
    filter: EnvFilter,
    stderr_writer: W1,
    ansi_stderr: bool,
    file_writer: W2,
) -> Box<dyn Subscriber + Send + Sync>
where
    W1: for<'a> MakeWriter<'a> + Send + Sync + 'static,
    W2: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    match format {
        LogFormat::Compact => Box::new(
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .event_format(CompactEventFormatter::new(ansi_stderr))
                        .with_writer(stderr_writer)
                        .with_ansi(ansi_stderr),
                )
                .with(
                    tracing_subscriber::fmt::layer()
                        .event_format(CompactEventFormatter::new(false))
                        .with_writer(file_writer)
                        .with_ansi(false),
                ),
        ),
        LogFormat::Json => Box::new(
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_timer(UtcMillisTimer)
                        .with_writer(stderr_writer)
                        .with_ansi(false)
                        .json()
                        .flatten_event(true),
                )
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_timer(UtcMillisTimer)
                        .with_writer(file_writer)
                        .with_ansi(false)
                        .json()
                        .flatten_event(true),
                ),
        ),
        LogFormat::Spring => Box::new(
            tracing_subscriber::registry()
                .with(filter)
                .with(
                    tracing_subscriber::fmt::layer()
                        .event_format(SpringEventFormatter)
                        .with_writer(stderr_writer)
                        .with_ansi(false),
                )
                .with(
                    tracing_subscriber::fmt::layer()
                        .event_format(SpringEventFormatter)
                        .with_writer(file_writer)
                        .with_ansi(false),
                ),
        ),
    }
}

/// Installs the process-wide `tracing` subscriber according to `cfg` (and optional `RUST_LOG`
/// environment override).
///
/// Logs go to stderr (preserving stdout for CLI subcommand payloads) and, when `cfg.file` is set,
/// simultaneously to a native rolling log file with ANSI disabled.
pub fn init_logging_with_config(
    cfg: &LogConfig,
    cli_filter: Option<&str>,
    toml_filter: Option<&str>,
    ansi_stderr: bool,
) -> Result<()> {
    set_active_log_modes(cfg.format, cfg.produced_blocks);
    let env_raw = std::env::var(LOG_FILTER_ENV).ok();
    let (filter, rejected) = resolve_log_filter(cli_filter, env_raw.as_deref(), toml_filter);

    let subscriber: Box<dyn Subscriber + Send + Sync> = if let Some(path) = &cfg.file {
        let rolling = RollingFileWriter::open(RollingFileConfig {
            path: path.clone(),
            rotation: cfg.rotation,
            max_size_bytes: cfg.max_size_mb.saturating_mul(1024 * 1024),
            max_files: cfg.max_files,
        })?;
        build_dual_writer_subscriber(cfg.format, filter, io::stderr, ansi_stderr, rolling)
    } else {
        build_single_writer_subscriber(cfg.format, filter, io::stderr, ansi_stderr)
    };

    if let Err(err) = subscriber.try_init() {
        eprintln!("WARN   logging subscriber not installed: {err}");
        return Ok(());
    }
    if let Some((source, msg)) = rejected {
        tracing::warn!(
            target: "node",
            source,
            fallback = DEFAULT_LOG_FILTER,
            "ignoring invalid log filter {msg}"
        );
    }
    Ok(())
}

/// Per-block metrics emitted by the block producer loop.
#[derive(Debug, Clone)]
pub struct ProducedBlockLogEntry {
    pub block_num: u32,
    pub block_id_hex: String,
    pub block_timestamp_us: i64,
    pub producer: String,
    pub slot: u32,
    pub blocks_per_round: u32,
    pub transactions_applied: usize,
    pub has_qc: bool,
    pub lib_block_num: u32,
    pub bytes: usize,
    pub exec_us: u64,
    pub lead_ms: i64,
    pub queue_wait_us: u64,
}

/// Aggregated summary of one completed (or flushed) producer round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProducedRoundSummary {
    pub producer: String,
    pub round_id: u32,
    pub blocks_produced: u32,
    pub blocks_per_round: u32,
    pub first_block_num: u32,
    pub last_block_num: u32,
    pub total_txs: usize,
    pub qc_blocks: u32,
    pub min_exec_us: u64,
    pub max_exec_us: u64,
    pub avg_exec_us: u64,
    pub last_lead_ms: i64,
    pub max_queue_wait_us: u64,
}

struct ActiveRoundAcc {
    producer: String,
    round_id: u32,
    blocks_per_round: u32,
    blocks_produced: u32,
    first_block_num: u32,
    last_block_num: u32,
    last_slot: u32,
    total_txs: usize,
    qc_blocks: u32,
    min_exec_us: u64,
    max_exec_us: u64,
    sum_exec_us: u128,
    last_lead_ms: i64,
    max_queue_wait_us: u64,
}

impl ActiveRoundAcc {
    fn from_entry(entry: &ProducedBlockLogEntry, round_id: u32, bpr: u32) -> Self {
        Self {
            producer: entry.producer.clone(),
            round_id,
            blocks_per_round: bpr,
            blocks_produced: 1,
            first_block_num: entry.block_num,
            last_block_num: entry.block_num,
            last_slot: entry.slot,
            total_txs: entry.transactions_applied,
            qc_blocks: u32::from(entry.has_qc),
            min_exec_us: entry.exec_us,
            max_exec_us: entry.exec_us,
            sum_exec_us: u128::from(entry.exec_us),
            last_lead_ms: entry.lead_ms,
            max_queue_wait_us: entry.queue_wait_us,
        }
    }

    fn absorb(&mut self, entry: &ProducedBlockLogEntry) {
        self.blocks_produced = self.blocks_produced.saturating_add(1);
        self.last_block_num = entry.block_num;
        self.last_slot = entry.slot;
        self.total_txs = self.total_txs.saturating_add(entry.transactions_applied);
        self.qc_blocks = self.qc_blocks.saturating_add(u32::from(entry.has_qc));
        self.min_exec_us = self.min_exec_us.min(entry.exec_us);
        self.max_exec_us = self.max_exec_us.max(entry.exec_us);
        self.sum_exec_us = self.sum_exec_us.saturating_add(u128::from(entry.exec_us));
        self.last_lead_ms = entry.lead_ms;
        self.max_queue_wait_us = self.max_queue_wait_us.max(entry.queue_wait_us);
    }

    fn into_summary(self) -> ProducedRoundSummary {
        let count = u128::from(self.blocks_produced.max(1));
        let avg_exec_us = u64::try_from(self.sum_exec_us / count).unwrap_or(u64::MAX);
        ProducedRoundSummary {
            producer: self.producer,
            round_id: self.round_id,
            blocks_produced: self.blocks_produced,
            blocks_per_round: self.blocks_per_round,
            first_block_num: self.first_block_num,
            last_block_num: self.last_block_num,
            total_txs: self.total_txs,
            qc_blocks: self.qc_blocks,
            min_exec_us: self.min_exec_us,
            max_exec_us: self.max_exec_us,
            avg_exec_us,
            last_lead_ms: self.last_lead_ms,
            max_queue_wait_us: self.max_queue_wait_us,
        }
    }
}

/// Accumulates consecutive locally produced blocks into per-round summaries.
#[derive(Default)]
pub struct ProducerRoundLogTracker {
    active: Option<ActiveRoundAcc>,
}

impl ProducerRoundLogTracker {
    /// Records a newly produced block, returning any completed round summaries (usually `0` or
    /// `1`, or `2` when a partial prior round is closed by a 1-block round).
    pub fn record(&mut self, entry: &ProducedBlockLogEntry) -> Vec<ProducedRoundSummary> {
        let bpr = entry.blocks_per_round.max(1);
        let round_id = entry.slot / bpr;
        let slot_in_round = entry.slot % bpr;
        let mut flushed = Vec::new();

        let same_round = self
            .active
            .as_ref()
            .is_some_and(|acc| acc.round_id == round_id && acc.producer == entry.producer);

        if same_round {
            if let Some(acc) = self.active.as_mut() {
                acc.absorb(entry);
            }
        } else {
            if let Some(prev) = self.active.take() {
                flushed.push(prev.into_summary());
            }
            self.active = Some(ActiveRoundAcc::from_entry(entry, round_id, bpr));
        }

        if slot_in_round.saturating_add(1) >= bpr
            && let Some(done) = self.active.take()
        {
            flushed.push(done.into_summary());
        }
        flushed
    }

    /// Flushes an open partial round if the chain slot has moved past the round boundary
    /// (for example after a mid-round pause or HA handoff).
    pub fn flush_if_past_slot(&mut self, current_slot: u32) -> Option<ProducedRoundSummary> {
        let should_flush = self.active.as_ref().is_some_and(|acc| {
            let round_end_slot = acc
                .round_id
                .saturating_add(1)
                .saturating_mul(acc.blocks_per_round);
            current_slot >= round_end_slot || current_slot > acc.last_slot.saturating_add(2)
        });
        if should_flush {
            self.active.take().map(ActiveRoundAcc::into_summary)
        } else {
            None
        }
    }

    /// Unconditionally flushes any open partial round (e.g. on shutdown).
    pub fn flush(&mut self) -> Option<ProducedRoundSummary> {
        self.active.take().map(ActiveRoundAcc::into_summary)
    }
}

/// Logs one produced block (and any completed round summaries) according to the active
/// [`LogFormat`] and [`ProducedBlockLogMode`].
pub fn log_produced_block(tracker: &mut ProducerRoundLogTracker, entry: &ProducedBlockLogEntry) {
    let format = active_log_format();
    let mode = active_produced_block_log_mode();
    let short_id = &entry.block_id_hex[..entry.block_id_hex.len().min(16)];

    match format {
        LogFormat::Spring => {
            let ts = format_spring_block_timestamp_us(entry.block_timestamp_us);
            let msg = format!(
                "Produced block {short_id}... #{} @ {ts} signed by {} [trxs: {}, lib: {}, confirmed: 0]",
                entry.block_num, entry.producer, entry.transactions_applied, entry.lib_block_num,
            );
            if mode == ProducedBlockLogMode::Block {
                tracing::info!(
                    target: "producer",
                    block_num = entry.block_num,
                    producer = %entry.producer,
                    slot = entry.slot,
                    txs = entry.transactions_applied,
                    qc = entry.has_qc,
                    lib = entry.lib_block_num,
                    exec_us = entry.exec_us,
                    lead_ms = entry.lead_ms,
                    queue_wait_us = entry.queue_wait_us,
                    "{msg}"
                );
            } else {
                tracing::debug!(
                    target: "producer",
                    block_num = entry.block_num,
                    producer = %entry.producer,
                    "{msg}"
                );
            }
            for summary in tracker.record(entry) {
                if mode == ProducedBlockLogMode::Round {
                    emit_round_summary(&summary);
                }
            }
        }
        LogFormat::Compact | LogFormat::Json => {
            if mode == ProducedBlockLogMode::Block {
                tracing::info!(
                    target: "producer",
                    block_num = entry.block_num,
                    producer = %entry.producer,
                    slot = entry.slot,
                    txs = entry.transactions_applied,
                    qc = entry.has_qc,
                    bytes = entry.bytes,
                    exec_us = entry.exec_us,
                    lead_ms = entry.lead_ms,
                    queue_wait_us = entry.queue_wait_us,
                    id = short_id,
                    "PROD #{} ({}) slot={} txs={} qc={} {}B in {}us lead={}ms queue_wait={}us",
                    entry.block_num,
                    entry.producer,
                    entry.slot,
                    entry.transactions_applied,
                    entry.has_qc,
                    entry.bytes,
                    entry.exec_us,
                    entry.lead_ms,
                    entry.queue_wait_us,
                );
            } else {
                tracing::debug!(
                    target: "producer",
                    block_num = entry.block_num,
                    producer = %entry.producer,
                    slot = entry.slot,
                    txs = entry.transactions_applied,
                    qc = entry.has_qc,
                    bytes = entry.bytes,
                    exec_us = entry.exec_us,
                    lead_ms = entry.lead_ms,
                    queue_wait_us = entry.queue_wait_us,
                    id = short_id,
                    "PROD #{} ({}) slot={} txs={} qc={} {}B in {}us lead={}ms queue_wait={}us",
                    entry.block_num,
                    entry.producer,
                    entry.slot,
                    entry.transactions_applied,
                    entry.has_qc,
                    entry.bytes,
                    entry.exec_us,
                    entry.lead_ms,
                    entry.queue_wait_us,
                );
            }
            for summary in tracker.record(entry) {
                emit_round_summary(&summary);
            }
        }
    }
}

/// Emits a completed or flushed [`ProducedRoundSummary`] at `INFO`.
pub fn emit_round_summary(s: &ProducedRoundSummary) {
    tracing::info!(
        target: "producer",
        producer = %s.producer,
        blocks = s.blocks_produced,
        blocks_per_round = s.blocks_per_round,
        first_block = s.first_block_num,
        last_block = s.last_block_num,
        txs = s.total_txs,
        qc_blocks = s.qc_blocks,
        exec_min_us = s.min_exec_us,
        exec_max_us = s.max_exec_us,
        exec_avg_us = s.avg_exec_us,
        lead_last_ms = s.last_lead_ms,
        max_queue_wait_us = s.max_queue_wait_us,
        "PROD round {} {}/{} #{}..=#{} txs={} qc={}/{} exec={}..{}us(avg={}us) lead_last={}ms max_qwait={}us",
        s.producer,
        s.blocks_produced,
        s.blocks_per_round,
        s.first_block_num,
        s.last_block_num,
        s.total_txs,
        s.qc_blocks,
        s.blocks_produced,
        s.min_exec_us,
        s.max_exec_us,
        s.avg_exec_us,
        s.last_lead_ms,
        s.max_queue_wait_us,
    );
}

/// Logs an applied incoming block from a peer (`INFO` in Spring format matching `nodeos`
/// `Received block ...`, `DEBUG` in Compact/JSON formats to keep normal logs quiet).
#[allow(clippy::too_many_arguments)]
pub fn log_received_block(
    block_num: u32,
    block_id_hex: &str,
    block_timestamp_us: i64,
    producer: &str,
    transactions_applied: usize,
    lib_block_num: u32,
    latency_ms: i64,
) {
    let short_id = &block_id_hex[..block_id_hex.len().min(16)];
    match active_log_format() {
        LogFormat::Spring => {
            let ts = format_spring_block_timestamp_us(block_timestamp_us);
            tracing::info!(
                target: "net_plugin",
                block_num,
                producer,
                txs = transactions_applied,
                lib = lib_block_num,
                latency_ms,
                id = short_id,
                "Received block {short_id}... #{block_num} @ {ts} signed by {producer} [trxs: {transactions_applied}, lib: {lib_block_num}, conf: 0, latency: {latency_ms} ms]"
            );
        }
        LogFormat::Compact | LogFormat::Json => {
            tracing::debug!(
                target: "node",
                block_num,
                producer,
                txs = transactions_applied,
                lib = lib_block_num,
                latency_ms,
                id = short_id,
                "RECV #{block_num} ({producer}) lib=#{lib_block_num} txs={transactions_applied} latency={latency_ms}ms id={short_id}"
            );
        }
    }
}

/// Snapshot passed to [`log_status_line`] for periodic live node status heartbeats.
#[derive(Debug, Clone)]
pub struct NodeStatusLogLine<'a> {
    pub state_tag: &'a str,
    pub block_num: u32,
    pub lib_block_num: u32,
    pub blk_per_sec: f64,
    pub age_ms: i64,
    pub age_display: &'a str,
    pub peers: usize,
    pub mempool: usize,
    pub ha_state: Option<&'a str>,
    pub ha_epoch: Option<u64>,
    pub short_id: &'a str,
}

/// Emits one structured live status line (`LIVE`/`SYNC` at `INFO`, stale `IDLE` at `WARN`).
pub fn log_status_line(s: &NodeStatusLogLine<'_>) {
    let ha_suffix = match (s.ha_state, s.ha_epoch) {
        (Some(st), Some(ep)) => format!(" ha={st}/e{ep}"),
        (Some(st), None) => format!(" ha={st}"),
        _ => String::new(),
    };
    let rate = format!("{:+.1}", s.blk_per_sec);

    if s.state_tag == "IDLE" && s.age_ms > 5_000 {
        tracing::warn!(
            target: "node",
            state = s.state_tag,
            head = s.block_num,
            lib = s.lib_block_num,
            blk_per_sec = s.blk_per_sec,
            age_ms = s.age_ms,
            peers = s.peers,
            mempool = s.mempool,
            ha_state = s.ha_state,
            ha_epoch = s.ha_epoch,
            id = s.short_id,
            "{:<4} #{} lib=#{} {} blk/s age={} peers={} mempool={}{} id={}",
            s.state_tag,
            s.block_num,
            s.lib_block_num,
            rate,
            s.age_display.trim(),
            s.peers,
            s.mempool,
            ha_suffix,
            s.short_id,
        );
    } else {
        tracing::info!(
            target: "node",
            state = s.state_tag,
            head = s.block_num,
            lib = s.lib_block_num,
            blk_per_sec = s.blk_per_sec,
            age_ms = s.age_ms,
            peers = s.peers,
            mempool = s.mempool,
            ha_state = s.ha_state,
            ha_epoch = s.ha_epoch,
            id = s.short_id,
            "{:<4} #{} lib=#{} {} blk/s age={} peers={} mempool={}{} id={}",
            s.state_tag,
            s.block_num,
            s.lib_block_num,
            rate,
            s.age_display.trim(),
            s.peers,
            s.mempool,
            ha_suffix,
            s.short_id,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering as AtomicOrdering};

    #[derive(Clone, Default)]
    struct CapturedSink(Arc<Mutex<Vec<u8>>>);

    impl Write for CapturedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl CapturedSink {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).expect("utf8 log output")
        }
    }

    fn sample_entry(
        slot: u32,
        block_num: u32,
        exec_us: u64,
        has_qc: bool,
    ) -> ProducedBlockLogEntry {
        ProducedBlockLogEntry {
            block_num,
            block_id_hex: format!(
                "{block_num:08x}ad69d3673775337c76587c7c3c07e552894b3c0b220009b43711f2f6"
            ),
            block_timestamp_us: 1_765_335_365_800_000,
            producer: "rioblocks".to_owned(),
            slot,
            blocks_per_round: 30,
            transactions_applied: 2,
            has_qc,
            lib_block_num: block_num.saturating_sub(2),
            bytes: 402,
            exec_us,
            lead_ms: 450,
            queue_wait_us: 15,
        }
    }

    #[test]
    fn utc_ms_formatting_matches_known_dates_and_leap_years() {
        assert_eq!(format_utc_ms(0), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T23:59:59.987Z (leap day)
        assert_eq!(format_utc_ms(1_709_251_199_987), "2024-02-29T23:59:59.987Z");
        // 2026-12-10T02:56:05.800Z -> 1796871365800 ms
        assert_eq!(
            format_spring_timestamp_ms(1_796_871_365_800),
            "2026-12-10T02:56:05.800"
        );
        assert_eq!(
            format_spring_block_timestamp_us(1_796_871_365_800_000),
            "2026-12-10T02:56:05.800"
        );
    }

    #[test]
    fn filter_precedence_cli_over_env_over_toml_over_default() {
        let (f, rej) = resolve_log_filter(None, None, None);
        assert_eq!(f.to_string(), DEFAULT_LOG_FILTER);
        assert!(rej.is_none());

        let (f, rej) = resolve_log_filter(None, None, Some("warn"));
        assert_eq!(f.to_string(), "warn");
        assert!(rej.is_none());

        let (f, rej) = resolve_log_filter(None, Some("debug"), Some("warn"));
        assert_eq!(f.to_string(), "debug");
        assert!(rej.is_none());

        let (f, rej) = resolve_log_filter(Some("error"), Some("debug"), Some("warn"));
        assert_eq!(f.to_string(), "error");
        assert!(rej.is_none());

        let (f, rej) = resolve_log_filter(Some("antelope_node=bogus"), None, None);
        assert_eq!(f.to_string(), DEFAULT_LOG_FILTER);
        let (source, msg) = rej.expect("invalid directive reported");
        assert_eq!(source, "--log-filter");
        assert!(msg.contains("bogus"));
    }

    #[test]
    fn compact_json_and_spring_subscribers_emit_expected_formats() {
        // 1. Compact format includes UTC ms timestamp and HA role/epoch.
        let sink = CapturedSink::default();
        let w = sink.clone();
        let sub = build_single_writer_subscriber(
            LogFormat::Compact,
            EnvFilter::new("info"),
            move || w.clone(),
            false,
        );
        tracing::subscriber::with_default(sub, || {
            log_status_line(&NodeStatusLogLine {
                state_tag: "LIVE",
                block_num: 6_487_500,
                lib_block_num: 6_487_498,
                blk_per_sec: 5.0,
                age_ms: 200,
                age_display: "0.2s",
                peers: 5,
                mempool: 0,
                ha_state: Some("active"),
                ha_epoch: Some(363),
                short_id: "0062fdd4a1b2c3d4",
            });
        });
        let compact = sink.text();
        assert!(compact.contains("INFO"), "{compact}");
        assert!(
            compact.contains("LIVE #6487500 lib=#6487498 +5.0 blk/s"),
            "{compact}"
        );
        assert!(compact.contains("ha=active/e363"), "{compact}");
        assert!(
            !compact.contains("state=\"LIVE\""),
            "compact operator summaries should not repeat structured k=v tails: {compact}"
        );

        // 2. JSON format parses cleanly with serde_json and carries typed fields.
        let sink = CapturedSink::default();
        let w = sink.clone();
        let sub = build_single_writer_subscriber(
            LogFormat::Json,
            EnvFilter::new("info"),
            move || w.clone(),
            false,
        );
        tracing::subscriber::with_default(sub, || {
            log_status_line(&NodeStatusLogLine {
                state_tag: "LIVE",
                block_num: 42,
                lib_block_num: 40,
                blk_per_sec: 5.0,
                age_ms: 150,
                age_display: "0.2s",
                peers: 4,
                mempool: 3,
                ha_state: Some("standby"),
                ha_epoch: Some(7),
                short_id: "0000002a12345678",
            });
        });
        let json_line = sink.text();
        let parsed: serde_json::Value =
            serde_json::from_str(json_line.trim()).expect("valid JSON log line");
        assert_eq!(parsed["level"], "INFO");
        assert_eq!(parsed["target"], "node");
        assert_eq!(parsed["head"], 42);
        assert_eq!(parsed["lib"], 40);
        assert_eq!(parsed["ha_state"], "standby");
        assert_eq!(parsed["ha_epoch"], 7);

        // 3. Spring format matches nodeos `info  YYYY-MM-DDTHH:MM:SS.mmm ... ] Produced/Received block ...`.
        let sink = CapturedSink::default();
        let w = sink.clone();
        let sub = build_single_writer_subscriber(
            LogFormat::Spring,
            EnvFilter::new("info"),
            move || w.clone(),
            false,
        );
        set_active_log_modes(LogFormat::Spring, ProducedBlockLogMode::Block);
        tracing::subscriber::with_default(sub, || {
            let mut tracker = ProducerRoundLogTracker::default();
            let entry = sample_entry(305_908_800, 6_483_428, 310, true);
            log_produced_block(&mut tracker, &entry);
            log_received_block(
                6_483_458,
                "0062ee02abcd12340000000000000000",
                1_796_871_366_000_000,
                "saltantbpmsc",
                1,
                6_483_456,
                120,
            );
        });
        // Reset global mode back to default so parallel tests aren't affected.
        set_active_log_modes(LogFormat::Compact, ProducedBlockLogMode::Round);

        let spring = sink.text();
        let lines: Vec<&str> = spring.lines().collect();
        assert_eq!(lines.len(), 2, "{spring}");
        assert!(lines[0].starts_with("info  "), "{}", lines[0]);
        assert!(
            lines[0].contains("] Produced block 0062ede4ad69d367... #6483428 @ "),
            "{}",
            lines[0]
        );
        assert!(
            lines[0].contains("signed by rioblocks [trxs: 2, lib: 6483426, confirmed: 0]"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].contains(
                "] Received block 0062ee02abcd1234... #6483458 @ 2026-12-10T02:56:06.000 signed by saltantbpmsc [trxs: 1, lib: 6483456, conf: 0, latency: 120 ms]"
            ),
            "{}",
            lines[1]
        );
    }

    #[test]
    fn producer_round_tracker_emits_full_and_partial_summaries() {
        let mut tracker = ProducerRoundLogTracker::default();
        // Full 30-block round (slots 300..=329).
        let mut emitted = Vec::new();
        for i in 0..30u32 {
            let entry = sample_entry(300 + i, 1000 + i, 200 + u64::from(i) * 10, i > 0);
            emitted.extend(tracker.record(&entry));
        }
        assert_eq!(emitted.len(), 1);
        let s = &emitted[0];
        assert_eq!(s.producer, "rioblocks");
        assert_eq!(s.blocks_produced, 30);
        assert_eq!(s.blocks_per_round, 30);
        assert_eq!(s.first_block_num, 1000);
        assert_eq!(s.last_block_num, 1029);
        assert_eq!(s.total_txs, 60);
        assert_eq!(s.qc_blocks, 29);
        assert_eq!(s.min_exec_us, 200);
        assert_eq!(s.max_exec_us, 490);
        assert_eq!(s.avg_exec_us, 345);

        // Partial round interrupted at slot 604, flushed when slot advances past round boundary.
        for i in 0..5u32 {
            let entry = sample_entry(600 + i, 2000 + i, 300, true);
            assert!(tracker.record(&entry).is_empty());
        }
        assert!(tracker.flush_if_past_slot(605).is_none());
        let partial = tracker
            .flush_if_past_slot(630)
            .expect("partial round flushed once round window ends");
        assert_eq!(partial.blocks_produced, 5);
        assert_eq!(partial.first_block_num, 2000);
        assert_eq!(partial.last_block_num, 2004);
    }

    #[test]
    fn rolling_file_writer_rotates_by_day_and_size_and_prunes_max_files() {
        let dir = std::env::temp_dir().join(format!(
            "antelope-logging-test-{}-{}",
            std::process::id(),
            current_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let active_path = dir.join("antelope-node.log");
        // Unrelated file sharing prefix must never be pruned.
        let unrelated = dir.join("antelope-node.notes.log");
        fs::write(&unrelated, b"keep me").unwrap();

        // Day 1: 2026-12-10T00:00:00.000Z = 1_796_860_800_000 ms
        let clock_ms = Arc::new(AtomicI64::new(1_796_860_800_000));
        let clock_ref = Arc::clone(&clock_ms);
        let writer = RollingFileWriter::open_with_clock(
            RollingFileConfig {
                path: active_path.clone(),
                rotation: LogRotation::Daily,
                max_size_bytes: 40,
                max_files: 2,
            },
            Arc::new(move || clock_ref.load(AtomicOrdering::Relaxed)),
        )
        .expect("open rolling writer");

        // Write 1st line (30 bytes) -> stays in active file.
        writer
            .make_writer()
            .write_all(b"line-1-day1-00000000000000000\n")
            .unwrap();
        // Write 2nd line (30 bytes, exceeds 40B cap) -> rotates day1 base archive.
        writer
            .make_writer()
            .write_all(b"line-2-day1-00000000000000000\n")
            .unwrap();
        // Write 3rd line (exceeds 40B cap again on same day) -> rotates day1 .001 archive.
        writer
            .make_writer()
            .write_all(b"line-3-day1-00000000000000000\n")
            .unwrap();
        // Advance clock by 1 full day -> rotates to day1 .002 and prunes oldest (max_files=2).
        clock_ms.fetch_add(86_400_000, AtomicOrdering::Relaxed);
        writer
            .make_writer()
            .write_all(b"line-4-day2-00000000000000000\n")
            .unwrap();

        let mut names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        // Active + unrelated + at most 2 rotated archives = 4 files total.
        assert_eq!(names.len(), 4, "files in dir: {names:?}");
        assert!(names.contains(&"antelope-node.log".to_owned()), "{names:?}");
        assert!(
            names.contains(&"antelope-node.notes.log".to_owned()),
            "{names:?}"
        );
        assert!(
            names.contains(&"antelope-node.2026-12-10.001.log".to_owned()),
            "{names:?}"
        );
        assert!(
            names.contains(&"antelope-node.2026-12-10.002.log".to_owned()),
            "{names:?}"
        );
        assert_eq!(
            fs::read_to_string(&active_path).unwrap(),
            "line-4-day2-00000000000000000\n"
        );
        assert_eq!(fs::read_to_string(&unrelated).unwrap(), "keep me");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dual_writer_tees_to_file_without_ansi_escapes() {
        let dir = std::env::temp_dir().join(format!(
            "antelope-dual-log-test-{}-{}",
            std::process::id(),
            current_unix_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        let log_path = dir.join("node.log");
        let rolling = RollingFileWriter::open(RollingFileConfig {
            path: log_path.clone(),
            rotation: LogRotation::Never,
            max_size_bytes: 0,
            max_files: 0,
        })
        .unwrap();
        let stderr_sink = CapturedSink::default();
        let stderr_w = stderr_sink.clone();
        let sub = build_dual_writer_subscriber(
            LogFormat::Compact,
            EnvFilter::new("info"),
            move || stderr_w.clone(),
            true, // ANSI enabled on stderr
            rolling,
        );
        tracing::subscriber::with_default(sub, || {
            tracing::info!(target: "node", "hello dual sink");
        });
        let stderr_text = stderr_sink.text();
        let file_text = fs::read_to_string(&log_path).unwrap();
        assert!(stderr_text.contains("hello dual sink"), "{stderr_text}");
        assert!(file_text.contains("hello dual sink"), "{file_text}");
        assert!(
            !file_text.contains('\x1b'),
            "rolling file must never contain ANSI escape sequences: {file_text:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

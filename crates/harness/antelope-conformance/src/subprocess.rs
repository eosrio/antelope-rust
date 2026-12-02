//! Safe out-of-process [`SubprocessOracle`] client over OS stdin/stdout pipes.
//!
//! Enforces strict process isolation (zero in-process C++ / `eos-vm` linkage),
//! monotonic `request_id` correlation, per-request wall-clock timeouts with
//! guaranteed child termination (`kill` + `wait`), bounded stderr capture, and
//! automatic respawn recovery after a timeout or worker crash.

use std::io::Read;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::protocol::{PROTOCOL_VERSION, WireEnvelope, WireErrorCode, read_frame, write_frame};
use crate::{
    ConformanceError, ConformanceOracle, FixtureEnvelope, HarnessKind, IpcTransportConfig,
    OracleResponse,
};

const MAX_CAPTURED_STDERR_BYTES: usize = 8 * 1024;
const SHUTDOWN_GRACE_MS: u64 = 150;
const MIN_HANDSHAKE_TIMEOUT_MS: u64 = 15_000;

struct StderrTail {
    buf: Mutex<Vec<u8>>,
}

impl StderrTail {
    fn new() -> Self {
        Self {
            buf: Mutex::new(Vec::new()),
        }
    }

    fn push(&self, chunk: &[u8]) {
        if let Ok(mut guard) = self.buf.lock() {
            guard.extend_from_slice(chunk);
            if guard.len() > MAX_CAPTURED_STDERR_BYTES {
                let excess = guard.len() - MAX_CAPTURED_STDERR_BYTES;
                guard.drain(..excess);
            }
        }
    }

    fn snapshot(&self) -> String {
        self.buf
            .lock()
            .map(|guard| String::from_utf8_lossy(&guard).trim().to_owned())
            .unwrap_or_default()
    }
}

struct LiveWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<Result<Option<WireEnvelope>, ConformanceError>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    stderr_tail: Arc<StderrTail>,
}

impl LiveWorker {
    fn spawn(config: &IpcTransportConfig) -> Result<(Self, WorkerMetadata), ConformanceError> {
        let mut child = Command::new(&config.worker_command)
            .args(&config.worker_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                ConformanceError::Transport(format!(
                    "failed to spawn oracle worker '{}': {err}",
                    config.worker_command
                ))
            })?;

        let stdin = child.stdin.take().ok_or_else(|| {
            ConformanceError::Transport("failed to attach stdin pipe to oracle worker".into())
        })?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            ConformanceError::Transport("failed to attach stdout pipe to oracle worker".into())
        })?;
        let mut stderr = child.stderr.take().ok_or_else(|| {
            ConformanceError::Transport("failed to attach stderr pipe to oracle worker".into())
        })?;

        let stderr_tail = Arc::new(StderrTail::new());
        let stderr_tail_bg = Arc::clone(&stderr_tail);
        let stderr_thread = thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => stderr_tail_bg.push(&chunk[..n]),
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });

        let max_frame_bytes = config.max_frame_bytes;
        let (tx, rx) = mpsc::channel();
        let stdout_thread = thread::spawn(move || {
            loop {
                let item = read_frame(&mut stdout, max_frame_bytes);
                let stop = matches!(item, Ok(None) | Err(_));
                if tx.send(item).is_err() || stop {
                    break;
                }
            }
        });

        let mut worker = Self {
            child,
            stdin: Some(stdin),
            rx,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
            stderr_tail,
        };

        // Perform ANCR v1 Hello / HelloAck handshake with generous cold-start headroom
        // so tight per-fixture request timeouts never flake on process startup.
        let hello = WireEnvelope::Hello {
            client_name: "antelope-conformance".into(),
            protocol_version: PROTOCOL_VERSION,
        };
        if let Err(err) = worker.write(&hello, config.max_frame_bytes) {
            worker.kill_and_reap();
            return Err(err);
        }

        let handshake_timeout =
            Duration::from_millis(config.request_timeout_ms.max(MIN_HANDSHAKE_TIMEOUT_MS));
        let ack = match worker.recv_timeout(handshake_timeout, "<handshake>") {
            Ok(env) => env,
            Err(err) => {
                worker.kill_and_reap();
                return Err(err);
            }
        };

        match ack {
            WireEnvelope::HelloAck {
                oracle_name,
                oracle_version,
                protocol_version,
                supported_harnesses,
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    worker.kill_and_reap();
                    return Err(ConformanceError::Transport(format!(
                        "worker '{oracle_name}' negotiated protocol version {protocol_version}, expected {PROTOCOL_VERSION}"
                    )));
                }
                Ok((
                    worker,
                    WorkerMetadata {
                        oracle_name,
                        oracle_version,
                        supported_harnesses,
                    },
                ))
            }
            WireEnvelope::Error { code, message, .. } => {
                worker.kill_and_reap();
                Err(ConformanceError::Transport(format!(
                    "worker rejected handshake ({code:?}): {message}"
                )))
            }
            other => {
                worker.kill_and_reap();
                Err(ConformanceError::Transport(format!(
                    "unexpected handshake reply from worker: {other:?}"
                )))
            }
        }
    }

    fn write(
        &mut self,
        envelope: &WireEnvelope,
        max_frame_bytes: usize,
    ) -> Result<(), ConformanceError> {
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            ConformanceError::Transport("oracle worker stdin pipe is closed".into())
        })?;
        write_frame(stdin, envelope, max_frame_bytes)
    }

    fn recv_timeout(
        &mut self,
        timeout: Duration,
        fixture_id: &str,
    ) -> Result<WireEnvelope, ConformanceError> {
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(Some(envelope))) => Ok(envelope),
            Ok(Ok(None)) => {
                let detail = self.exit_and_stderr_summary();
                Err(ConformanceError::Transport(format!(
                    "oracle worker closed stdout unexpectedly on fixture '{fixture_id}' ({detail})"
                )))
            }
            Ok(Err(err)) => Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(ConformanceError::Timeout {
                fixture_id: fixture_id.to_owned(),
                timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
            }),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let detail = self.exit_and_stderr_summary();
                Err(ConformanceError::Transport(format!(
                    "oracle worker stdout reader terminated unexpectedly on fixture '{fixture_id}' ({detail})"
                )))
            }
        }
    }

    fn exit_and_stderr_summary(&mut self) -> String {
        let status = match self.child.try_wait() {
            Ok(Some(exit)) => format!("exit={exit}"),
            Ok(None) => "still running".into(),
            Err(err) => format!("status_err={err}"),
        };
        let stderr = self.stderr_tail.snapshot();
        if stderr.is_empty() {
            status
        } else {
            format!("{status}; stderr: {stderr}")
        }
    }

    fn graceful_shutdown(&mut self, max_frame_bytes: usize) {
        let _ = self.write(&WireEnvelope::Shutdown, max_frame_bytes);
        self.stdin.take();
        let deadline = Instant::now() + Duration::from_millis(SHUTDOWN_GRACE_MS);
        while Instant::now() < deadline {
            if matches!(self.child.try_wait(), Ok(Some(_))) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        self.kill_and_reap();
    }

    fn kill_and_reap(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

#[derive(Debug, Clone)]
struct WorkerMetadata {
    oracle_name: String,
    oracle_version: String,
    supported_harnesses: Vec<HarnessKind>,
}

/// Out-of-process [`ConformanceOracle`] communicating with an external worker binary
/// over OS stdin/stdout pipes using the `ANCR` v1 length-prefixed framing protocol.
pub struct SubprocessOracle {
    config: IpcTransportConfig,
    metadata: WorkerMetadata,
    auto_restart: bool,
    next_request_id: AtomicU64,
    respawn_count: AtomicU64,
    session: Mutex<Option<LiveWorker>>,
}

impl SubprocessOracle {
    /// Spawns the worker configured in `config` and completes the `ANCR` v1 handshake.
    pub fn spawn(config: IpcTransportConfig) -> Result<Self, ConformanceError> {
        let (worker, metadata) = LiveWorker::spawn(&config)?;
        Ok(Self {
            config,
            metadata,
            auto_restart: true,
            next_request_id: AtomicU64::new(1),
            respawn_count: AtomicU64::new(0),
            session: Mutex::new(Some(worker)),
        })
    }

    /// Configures whether the oracle automatically spawns a fresh worker after a
    /// timeout or worker crash (default: `true`).
    #[must_use]
    pub const fn with_auto_restart(mut self, auto_restart: bool) -> Self {
        self.auto_restart = auto_restart;
        self
    }

    /// Returns the worker version string announced during `HelloAck`.
    #[must_use]
    pub fn oracle_version(&self) -> &str {
        &self.metadata.oracle_version
    }

    /// Returns the number of times the worker was automatically respawned after a
    /// timeout or crash.
    #[must_use]
    pub fn respawn_count(&self) -> u64 {
        self.respawn_count.load(Ordering::Relaxed)
    }

    /// Gracefully shuts down the active worker subprocess (if running).
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.session.lock()
            && let Some(mut worker) = guard.take()
        {
            worker.graceful_shutdown(self.config.max_frame_bytes);
        }
    }
}

impl Drop for SubprocessOracle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl ConformanceOracle for SubprocessOracle {
    fn oracle_name(&self) -> &str {
        &self.metadata.oracle_name
    }

    fn supported_harnesses(&self) -> &[HarnessKind] {
        &self.metadata.supported_harnesses
    }

    fn execute(&self, request: &FixtureEnvelope) -> Result<OracleResponse, ConformanceError> {
        if !self.metadata.supported_harnesses.contains(&request.harness) {
            return Err(ConformanceError::UnsupportedHarness {
                oracle: self.metadata.oracle_name.clone(),
                harness: request.harness,
            });
        }

        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let wire_req = WireEnvelope::from_fixture(request_id, request);

        let mut guard = self.session.lock().map_err(|_| {
            ConformanceError::Transport("subprocess oracle session lock poisoned".into())
        })?;

        if guard.is_none() {
            if !self.auto_restart {
                return Err(ConformanceError::Transport(
                    "oracle worker is not running and auto_restart is disabled".into(),
                ));
            }
            let (fresh_worker, _meta) = LiveWorker::spawn(&self.config)?;
            self.respawn_count.fetch_add(1, Ordering::Relaxed);
            *guard = Some(fresh_worker);
        }

        let worker = guard.as_mut().expect("worker present");
        if let Err(err) = worker.write(&wire_req, self.config.max_frame_bytes) {
            // FrameTooLarge is a caller-side validation error — keep the healthy worker alive.
            if !matches!(err, ConformanceError::FrameTooLarge { .. })
                && let Some(mut dead) = guard.take()
            {
                dead.kill_and_reap();
            }
            return Err(err);
        }

        let timeout = Duration::from_millis(self.config.request_timeout_ms);
        let reply = match worker.recv_timeout(timeout, &request.fixture_id) {
            Ok(env) => env,
            Err(err) => {
                if let Some(mut failed) = guard.take() {
                    failed.kill_and_reap();
                }
                return Err(err);
            }
        };

        match reply {
            WireEnvelope::ExecuteResult { .. } => {
                let (reply_id, response) = reply.into_response()?;
                if reply_id != request_id {
                    if let Some(mut desynced) = guard.take() {
                        desynced.kill_and_reap();
                    }
                    return Err(ConformanceError::Transport(format!(
                        "request_id mismatch on fixture '{}': sent {request_id}, received {reply_id}",
                        request.fixture_id
                    )));
                }
                if response.fixture_id != request.fixture_id || response.harness != request.harness
                {
                    return Err(ConformanceError::Transport(format!(
                        "response correlation mismatch: expected ({}, '{}'), got ({}, '{}')",
                        request.harness.wire_name(),
                        request.fixture_id,
                        response.harness.wire_name(),
                        response.fixture_id
                    )));
                }
                Ok(response)
            }
            WireEnvelope::Error { code, message, .. } => match code {
                WireErrorCode::UnsupportedHarness => Err(ConformanceError::UnsupportedHarness {
                    oracle: self.metadata.oracle_name.clone(),
                    harness: request.harness,
                }),
                WireErrorCode::FrameTooLarge => Err(ConformanceError::FrameTooLarge {
                    actual: request.input_bytes.len(),
                    limit: self.config.max_frame_bytes,
                }),
                WireErrorCode::InvalidRequest | WireErrorCode::Internal => {
                    Err(ConformanceError::Transport(format!(
                        "worker error ({code:?}) on fixture '{}': {message}",
                        request.fixture_id
                    )))
                }
            },
            other => {
                if let Some(mut desynced) = guard.take() {
                    desynced.kill_and_reap();
                }
                Err(ConformanceError::Transport(format!(
                    "unexpected reply envelope on fixture '{}': {other:?}",
                    request.fixture_id
                )))
            }
        }
    }
}

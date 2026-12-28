//! Lazy pool of persistent stdio `sign-stream` helper workers for external
//! signer backends (`OsKeychainSigner`, `Pkcs11Signer`, `CloudKmsSigner`).
//!
//! Protocol:
//! - Persistent worker: `<helper> sign-stream --uri <uri>`
//!   - Request line on stdin: `<lowercase_hex_message>\n`
//!   - Response line on stdout: `<hex_signature>\n` (bounded to [`MAX_HELPER_OUTPUT_LEN`])
//! - Legacy one-shot fallback: `<helper> sign --uri <uri>`
//!   - Raw message bytes on stdin, `<hex_signature>\n` on stdout.

use std::fmt;
use std::io::{self, BufRead, BufReader, Write};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::{Condvar, Mutex};

use pqvcs_kernel::crypto::{SigAlgorithm, Signature};
use pqvcs_kernel::{KernelError, SigError};

use crate::signer::{decode_hex_strict, MAX_HELPER_OUTPUT_LEN};

/// Upper bound on concurrent persistent helper worker processes per signer instance.
pub(crate) const MAX_HELPER_WORKERS: usize = 8;

/// Lowercase ASCII hex lookup table.
const HEX_LOWER: [u8; 16] = *b"0123456789abcdef";

/// Computes the default persistent worker budget from host parallelism,
/// clamped to `1..=MAX_HELPER_WORKERS`.
pub(crate) fn default_worker_budget() -> usize {
    std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_HELPER_WORKERS)
}

/// Encodes `bytes` as lowercase ASCII hex followed by `\n`.
fn encode_hex_line(bytes: &[u8]) -> Vec<u8> {
    let cap = bytes.len().saturating_mul(2).saturating_add(1);
    let mut out = Vec::with_capacity(cap);
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&h), Some(&l)) = (HEX_LOWER.get(hi), HEX_LOWER.get(lo)) {
            out.push(h);
            out.push(l);
        }
    }
    out.push(b'\n');
    out
}

/// Result of reading a single newline-delimited response line bounded to `max_len`.
enum LineRead {
    /// A complete `\n`-terminated line (without the trailing `\n`).
    Line(Vec<u8>),
    /// EOF reached before `\n` (worker exited or closed stdout).
    Eof,
    /// Line length (including `\n`) exceeded `max_len`.
    TooLong,
    /// Underlying I/O error.
    Io,
}

/// Reads one `\n`-terminated line from `reader` without allocating more than `max_len` bytes.
fn read_bounded_line(reader: &mut BufReader<ChildStdout>, max_len: usize) -> LineRead {
    let mut line = Vec::new();
    loop {
        let buf = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return LineRead::Io,
        };
        if buf.is_empty() {
            return LineRead::Eof;
        }
        if let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') {
            let consumed = nl_pos.saturating_add(1);
            if line.len().saturating_add(consumed) > max_len {
                return LineRead::TooLong;
            }
            if let Some(chunk) = buf.get(..nl_pos) {
                line.extend_from_slice(chunk);
            }
            reader.consume(consumed);
            return LineRead::Line(line);
        }
        let chunk_len = buf.len();
        if line.len().saturating_add(chunk_len) > max_len {
            return LineRead::TooLong;
        }
        line.extend_from_slice(buf);
        reader.consume(chunk_len);
    }
}

/// Failure category for a single [`StreamWorker`] signing exchange.
enum WorkerError {
    /// Pipe write failure, EOF before response, or I/O failure.
    Transport,
    /// Oversized stdout line or non-UTF-8 / invalid hex response.
    Malformed { too_long: bool },
}

/// One persistent `<helper> sign-stream --uri <uri>` child process.
struct StreamWorker {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    reaped: bool,
}

impl StreamWorker {
    fn spawn(program: &Path, uri: &str) -> Result<Self, KernelError> {
        let mut child = Command::new(program)
            .args(["sign-stream", "--uri", uri])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| KernelError::InvalidParams("signer helper could not be started"))?;

        let stdin = child.stdin.take().ok_or(KernelError::InvalidParams(
            "signer helper stdin unavailable",
        ))?;
        let stdout = child.stdout.take().ok_or(KernelError::InvalidParams(
            "signer helper stdout unavailable",
        ))?;

        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            reaped: false,
        })
    }

    fn sign_line(
        &mut self,
        request_line: &[u8],
        alg: SigAlgorithm,
    ) -> Result<Signature, WorkerError> {
        let Some(stdin) = self.stdin.as_mut() else {
            return Err(WorkerError::Transport);
        };
        if stdin.write_all(request_line).is_err() || stdin.flush().is_err() {
            return Err(WorkerError::Transport);
        }
        let line = match read_bounded_line(&mut self.stdout, MAX_HELPER_OUTPUT_LEN) {
            LineRead::Line(bytes) => bytes,
            LineRead::Eof | LineRead::Io => return Err(WorkerError::Transport),
            LineRead::TooLong => return Err(WorkerError::Malformed { too_long: true }),
        };
        let Ok(text) = std::str::from_utf8(&line) else {
            return Err(WorkerError::Malformed { too_long: false });
        };
        let Some(sig_bytes) = decode_hex_strict(text.trim()) else {
            return Err(WorkerError::Malformed { too_long: false });
        };
        Ok(Signature::new(alg, sig_bytes))
    }

    /// Closes stdin to signal EOF and waits for the child process to exit.
    fn shutdown_and_reap(mut self) -> Option<ExitStatus> {
        let _ = self.stdin.take();
        self.reaped = true;
        self.child.wait().ok()
    }

    /// Terminates a misbehaving child process and reaps it immediately.
    fn kill_and_reap(mut self) {
        let _ = self.stdin.take();
        let _ = self.child.kill();
        self.reaped = true;
        let _ = self.child.wait();
    }
}

impl Drop for StreamWorker {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.stdin.take();
            self.reaped = true;
            let _ = self.child.wait();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamMode {
    /// No `sign-stream` probe has completed yet; concurrent cold callers may
    /// spawn up to `worker_budget` workers in parallel.
    Unknown,
    /// Helper supports `sign-stream --uri <uri>`.
    Supported,
    /// Helper does not support `sign-stream`; always use one-shot `sign --uri <uri>`.
    OneShotOnly,
}

struct PoolState {
    mode: StreamMode,
    idle: Vec<StreamWorker>,
    /// Number of workers currently leased or being spawned/probed.
    /// Invariant: `idle.len() + in_flight <= worker_budget`.
    in_flight: usize,
}

enum AcquireOutcome {
    Probe,
    UseOneShot,
    Existing(StreamWorker),
    SpawnNew,
}

/// RAII guard ensuring a reserved `in_flight` slot is always released if a
/// caller exits early.
struct SlotGuard<'a> {
    pool: &'a HelperPool,
    active: bool,
}

impl<'a> SlotGuard<'a> {
    fn new(pool: &'a HelperPool) -> Self {
        Self { pool, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = self
            .pool
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.in_flight = state.in_flight.saturating_sub(1);
        self.pool.available.notify_one();
    }
}

/// Thread-safe lazy pool of persistent `sign-stream` helper workers with
/// automatic fallback to legacy one-shot `sign --uri <uri>`.
pub(crate) struct HelperPool {
    program: PathBuf,
    uri: String,
    worker_budget: usize,
    state: Mutex<PoolState>,
    available: Condvar,
}

impl fmt::Debug for HelperPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HelperPool")
            .field("program", &self.program)
            .field("uri", &self.uri)
            .field("worker_budget", &self.worker_budget)
            .finish()
    }
}

impl HelperPool {
    /// Creates a new lazy helper pool with the default worker budget.
    /// Spawns zero processes until the first [`Self::sign`] call.
    pub(crate) fn new(program: PathBuf, uri: String) -> Self {
        Self::with_budget(program, uri, default_worker_budget())
    }

    /// Creates a new lazy helper pool with an explicit `worker_budget` (clamped to `>= 1`).
    pub(crate) fn with_budget(program: PathBuf, uri: String, worker_budget: usize) -> Self {
        Self {
            program,
            uri,
            worker_budget: worker_budget.max(1),
            state: Mutex::new(PoolState {
                mode: StreamMode::Unknown,
                idle: Vec::new(),
                in_flight: 0,
            }),
            available: Condvar::new(),
        }
    }

    /// Signs `message` via a pooled `sign-stream` worker, falling back to
    /// one-shot `sign --uri <uri>` for legacy helpers.
    pub(crate) fn sign(&self, message: &[u8], alg: SigAlgorithm) -> Result<Signature, KernelError> {
        match self.acquire() {
            AcquireOutcome::UseOneShot => self.sign_one_shot(message, alg),
            AcquireOutcome::Probe => self.probe_and_sign(message, alg),
            AcquireOutcome::Existing(worker) => self.sign_with_existing(worker, message, alg),
            AcquireOutcome::SpawnNew => self.sign_with_new_worker(message, alg),
        }
    }

    fn acquire(&self) -> AcquireOutcome {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            match state.mode {
                StreamMode::OneShotOnly => return AcquireOutcome::UseOneShot,
                StreamMode::Unknown => {
                    if state.in_flight < self.worker_budget {
                        state.in_flight = state.in_flight.saturating_add(1);
                        return AcquireOutcome::Probe;
                    }
                    state = self
                        .available
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                StreamMode::Supported => {
                    if let Some(worker) = state.idle.pop() {
                        state.in_flight = state.in_flight.saturating_add(1);
                        return AcquireOutcome::Existing(worker);
                    }
                    if state.in_flight < self.worker_budget {
                        state.in_flight = state.in_flight.saturating_add(1);
                        return AcquireOutcome::SpawnNew;
                    }
                    state = self
                        .available
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
            }
        }
    }

    fn return_worker(&self, worker: StreamWorker) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.in_flight = state.in_flight.saturating_sub(1);
        match state.mode {
            StreamMode::OneShotOnly => {
                drop(state);
                let _ = worker.shutdown_and_reap();
            }
            StreamMode::Unknown => {
                state.mode = StreamMode::Supported;
                state.idle.push(worker);
                self.available.notify_all();
            }
            StreamMode::Supported => {
                state.idle.push(worker);
                self.available.notify_one();
            }
        }
    }

    /// Releases an `in_flight` slot and transitions the pool to
    /// `StreamMode::OneShotOnly` unless another probe already marked
    /// `StreamMode::Supported`. Returns `true` when the caller should fall back
    /// to `sign_one_shot`.
    fn mark_one_shot_and_release(&self) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.in_flight = state.in_flight.saturating_sub(1);
        if state.mode == StreamMode::Supported {
            self.available.notify_one();
            false
        } else {
            state.mode = StreamMode::OneShotOnly;
            self.available.notify_all();
            true
        }
    }

    fn probe_and_sign(&self, message: &[u8], alg: SigAlgorithm) -> Result<Signature, KernelError> {
        let mut guard = SlotGuard::new(self);
        let mut worker = StreamWorker::spawn(&self.program, &self.uri)?;
        let request_line = encode_hex_line(message);

        match worker.sign_line(&request_line, alg) {
            Ok(sig) => {
                guard.disarm();
                self.return_worker(worker);
                Ok(sig)
            }
            Err(WorkerError::Transport) => {
                let _ = worker.shutdown_and_reap();
                guard.disarm();
                if self.mark_one_shot_and_release() {
                    self.sign_one_shot(message, alg)
                } else {
                    Err(KernelError::InvalidParams(
                        "signer helper stream worker exited unexpectedly",
                    ))
                }
            }
            Err(WorkerError::Malformed { too_long: true }) => {
                worker.kill_and_reap();
                // Guard drop releases the in_flight slot and notifies a waiter.
                Err(SigError::Malformed.into())
            }
            Err(WorkerError::Malformed { too_long: false }) => {
                // Distinguish a legacy helper that printed usage to stdout and exited non-zero
                // from a streaming helper that emitted invalid hex and exited cleanly on EOF.
                let status = worker.shutdown_and_reap();
                if status.is_some_and(|s| !s.success()) {
                    guard.disarm();
                    if self.mark_one_shot_and_release() {
                        self.sign_one_shot(message, alg)
                    } else {
                        Err(SigError::Malformed.into())
                    }
                } else {
                    Err(SigError::Malformed.into())
                }
            }
        }
    }

    fn sign_with_existing(
        &self,
        mut worker: StreamWorker,
        message: &[u8],
        alg: SigAlgorithm,
    ) -> Result<Signature, KernelError> {
        let mut guard = SlotGuard::new(self);
        let request_line = encode_hex_line(message);

        match worker.sign_line(&request_line, alg) {
            Ok(sig) => {
                guard.disarm();
                self.return_worker(worker);
                Ok(sig)
            }
            Err(WorkerError::Malformed { too_long }) => {
                if too_long {
                    worker.kill_and_reap();
                } else {
                    let _ = worker.shutdown_and_reap();
                }
                Err(SigError::Malformed.into())
            }
            Err(WorkerError::Transport) => {
                // Worker crashed mid-batch: reap it and spawn one replacement worker.
                let _ = worker.shutdown_and_reap();
                let mut replacement = StreamWorker::spawn(&self.program, &self.uri)?;
                match replacement.sign_line(&request_line, alg) {
                    Ok(sig) => {
                        guard.disarm();
                        self.return_worker(replacement);
                        Ok(sig)
                    }
                    Err(WorkerError::Malformed { too_long }) => {
                        if too_long {
                            replacement.kill_and_reap();
                        } else {
                            let _ = replacement.shutdown_and_reap();
                        }
                        Err(SigError::Malformed.into())
                    }
                    Err(WorkerError::Transport) => {
                        let _ = replacement.shutdown_and_reap();
                        Err(KernelError::InvalidParams(
                            "signer helper stream worker failed after restart",
                        ))
                    }
                }
            }
        }
    }

    fn sign_with_new_worker(
        &self,
        message: &[u8],
        alg: SigAlgorithm,
    ) -> Result<Signature, KernelError> {
        let mut guard = SlotGuard::new(self);
        let mut worker = StreamWorker::spawn(&self.program, &self.uri)?;
        let request_line = encode_hex_line(message);

        match worker.sign_line(&request_line, alg) {
            Ok(sig) => {
                guard.disarm();
                self.return_worker(worker);
                Ok(sig)
            }
            Err(WorkerError::Malformed { too_long }) => {
                if too_long {
                    worker.kill_and_reap();
                } else {
                    let _ = worker.shutdown_and_reap();
                }
                Err(SigError::Malformed.into())
            }
            Err(WorkerError::Transport) => {
                let _ = worker.shutdown_and_reap();
                Err(KernelError::InvalidParams(
                    "signer helper stream worker exited unexpectedly",
                ))
            }
        }
    }

    fn sign_one_shot(&self, message: &[u8], alg: SigAlgorithm) -> Result<Signature, KernelError> {
        let mut child = Command::new(&self.program)
            .args(["sign", "--uri", &self.uri])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| KernelError::InvalidParams("signer helper could not be started"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(message)
                .map_err(|_| KernelError::InvalidParams("signer helper stdin write failed"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|_| KernelError::InvalidParams("signer helper wait failed"))?;
        if !output.status.success() || output.stdout.len() > MAX_HELPER_OUTPUT_LEN {
            return Err(SigError::Malformed.into());
        }
        let text = std::str::from_utf8(&output.stdout)
            .map_err(|_| KernelError::from(SigError::Malformed))?;
        let sig_bytes =
            decode_hex_strict(text.trim()).ok_or_else(|| KernelError::from(SigError::Malformed))?;
        Ok(Signature::new(alg, sig_bytes))
    }
}

impl Drop for HelperPool {
    fn drop(&mut self) {
        let mut workers = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut state.idle)
        };
        // Signal EOF to every worker first so they shut down concurrently.
        for worker in &mut workers {
            let _ = worker.stdin.take();
        }
        // Reap every child process so zero zombies remain.
        for worker in workers {
            let _ = worker.shutdown_and_reap();
        }
    }
}

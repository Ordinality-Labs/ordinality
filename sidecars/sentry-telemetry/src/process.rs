use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::process::{Command, ExitStatus, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const MAX_CAPTURED_LINE_BYTES: usize = 2_048;

#[derive(Debug, Clone, Copy)]
pub struct CaptureLimits {
    pub tail_bytes: usize,
    pub line_limit: usize,
    pub line_bytes: usize,
}

#[derive(Debug, Default)]
pub struct StreamCapture {
    pub byte_count: u64,
    pub line_count: u64,
    pub dropped_line_count: u64,
    pub truncated_line_count: u64,
    pub tail: Vec<u8>,
    pub tail_truncated: bool,
    pub lines: Vec<String>,
    pub read_error: Option<String>,
    pub write_error: Option<String>,
}

impl StreamCapture {
    pub fn tail_text(&self) -> String {
        String::from_utf8_lossy(&self.tail).into_owned()
    }
}

#[derive(Debug)]
struct TeeState {
    capture: StreamCapture,
    pending_line: Vec<u8>,
    pending_truncated: bool,
}

fn append_pending(state: &mut TeeState, bytes: &[u8], limits: CaptureLimits) {
    let remaining = limits.line_bytes.saturating_sub(state.pending_line.len());
    let take = remaining.min(bytes.len());
    state.pending_line.extend_from_slice(&bytes[..take]);
    if bytes.len() > take && !state.pending_truncated {
        state.capture.truncated_line_count = state.capture.truncated_line_count.saturating_add(1);
        state.pending_truncated = true;
    }
}

fn finish_pending_line(state: &mut TeeState, limits: CaptureLimits) {
    state.capture.line_count = state.capture.line_count.saturating_add(1);
    if !state.pending_truncated
        && limits.line_limit > 0
        && state.capture.lines.len() < limits.line_limit
    {
        let mut line = String::from_utf8_lossy(&state.pending_line).into_owned();
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        state.capture.lines.push(line);
    } else if !state.pending_truncated && limits.line_limit > 0 {
        state.capture.dropped_line_count = state.capture.dropped_line_count.saturating_add(1);
    }
    state.pending_line.clear();
    state.pending_truncated = false;
}

fn spawn_tee<R, W>(mut reader: R, mut writer: W, limits: CaptureLimits) -> JoinHandle<StreamCapture>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    thread::spawn(move || {
        let mut state = TeeState {
            capture: StreamCapture::default(),
            pending_line: Vec::new(),
            pending_truncated: false,
        };
        let mut buffer = [0_u8; 8_192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => {
                    let chunk = &buffer[..count];
                    state.capture.byte_count =
                        state.capture.byte_count.saturating_add(chunk.len() as u64);
                    if limits.tail_bytes > 0 {
                        state.capture.tail.extend_from_slice(chunk);
                        let excess = state.capture.tail.len().saturating_sub(limits.tail_bytes);
                        if excess > 0 {
                            state.capture.tail.drain(..excess);
                            state.capture.tail_truncated = true;
                        }
                    }

                    let mut start = 0_usize;
                    for (index, byte) in chunk.iter().enumerate() {
                        if *byte == b'\n' {
                            append_pending(&mut state, &chunk[start..=index], limits);
                            finish_pending_line(&mut state, limits);
                            start = index.saturating_add(1);
                        }
                    }
                    if start < chunk.len() {
                        append_pending(&mut state, &chunk[start..], limits);
                    }

                    if let Err(error) = writer.write_all(chunk) {
                        state.capture.write_error = Some(error.to_string());
                        break;
                    }
                    if let Err(error) = writer.flush() {
                        state.capture.write_error = Some(error.to_string());
                        break;
                    }
                }
                Err(error) => {
                    state.capture.read_error = Some(error.to_string());
                    break;
                }
            }
        }
        if !state.pending_line.is_empty() {
            finish_pending_line(&mut state, limits);
        }
        state.capture
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Termination {
    Exit(i32),
    Signal(i32),
    Unknown,
}

#[derive(Debug)]
pub struct CompletedRun {
    pub termination: Termination,
    pub exit_code: u8,
    pub duration: Duration,
    pub stdout: StreamCapture,
    pub stderr: StreamCapture,
    pub child_pid: u32,
}

impl CompletedRun {
    pub fn succeeded(&self) -> bool {
        self.termination == Termination::Exit(0)
    }

    pub fn termination_text(&self) -> String {
        match self.termination {
            Termination::Exit(code) => format!("exit {code}"),
            Termination::Signal(signal) => format!("signal {signal}"),
            Termination::Unknown => "unknown termination".to_owned(),
        }
    }
}

fn termination(status: &ExitStatus) -> Termination {
    if let Some(code) = status.code() {
        return Termination::Exit(code);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return Termination::Signal(signal);
        }
    }
    Termination::Unknown
}

fn shell_exit_code(status: &ExitStatus) -> u8 {
    match status.code() {
        Some(0) => 0,
        Some(code) => u8::try_from(code).unwrap_or(1),
        None => {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    return 128_u8.saturating_add(u8::try_from(signal).unwrap_or(1));
                }
            }
            1
        }
    }
}

fn join_capture(handle: JoinHandle<StreamCapture>) -> StreamCapture {
    handle.join().unwrap_or_else(|_| StreamCapture {
        read_error: Some("output capture thread panicked".to_owned()),
        ..StreamCapture::default()
    })
}

#[cfg(unix)]
struct PreparedSignalForwarder {
    signals: signal_hook::iterator::Signals,
}

#[cfg(unix)]
impl PreparedSignalForwarder {
    fn new() -> io::Result<Self> {
        let signals = signal_hook::iterator::Signals::new(signal_hook::consts::TERM_SIGNALS)?;
        Ok(Self { signals })
    }

    fn start(self, child_pid: u32) -> ActiveSignalForwarder {
        let handle = self.signals.handle();
        let mut signals = self.signals;
        let thread = thread::spawn(move || {
            let Ok(pid) = i32::try_from(child_pid) else {
                return;
            };
            for signal in signals.forever() {
                if let Ok(signal) = nix::sys::signal::Signal::try_from(signal) {
                    let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), signal);
                }
            }
        });
        ActiveSignalForwarder { handle, thread }
    }
}

#[cfg(unix)]
struct ActiveSignalForwarder {
    handle: signal_hook::iterator::Handle,
    thread: JoinHandle<()>,
}

#[cfg(unix)]
impl ActiveSignalForwarder {
    fn stop(self) {
        self.handle.close();
        let _ = self.thread.join();
    }
}

/// Runs a command with stdin inherited and stdout/stderr streamed through to this process.
pub fn run_command(command: &[OsString], limits: CaptureLimits) -> io::Result<CompletedRun> {
    let Some((program, args)) = command.split_first() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
    };
    let started = Instant::now();
    #[cfg(unix)]
    let prepared_signal_forwarder = PreparedSignalForwarder::new().ok();
    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let child_pid = child.id();
    #[cfg(unix)]
    let signal_forwarder = prepared_signal_forwarder.map(|prepared| prepared.start(child_pid));
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "child stdout was not piped"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "child stderr was not piped"))?;
    let stdout_handle = spawn_tee(stdout, io::stdout(), limits);
    let stderr_handle = spawn_tee(stderr, io::stderr(), limits);
    let wait_result = child.wait();
    #[cfg(unix)]
    if let Some(signal_forwarder) = signal_forwarder {
        signal_forwarder.stop();
    }
    let stdout_capture = join_capture(stdout_handle);
    let stderr_capture = join_capture(stderr_handle);
    let status = wait_result?;
    Ok(CompletedRun {
        termination: termination(&status),
        exit_code: shell_exit_code(&status),
        duration: started.elapsed(),
        stdout: stdout_capture,
        stderr: stderr_capture,
        child_pid,
    })
}

#[cfg(test)]
mod tests {
    use super::{io, join_capture, run_command, spawn_tee, CaptureLimits, OsString};

    fn limits(tail_bytes: usize, line_limit: usize, line_bytes: usize) -> CaptureLimits {
        CaptureLimits {
            tail_bytes,
            line_limit,
            line_bytes,
        }
    }

    #[test]
    fn tee_captures_tail_lines_and_counts() {
        let input = b"alpha\nbeta\npartial";
        let handle = spawn_tee(
            io::Cursor::new(input.to_vec()),
            io::sink(),
            limits(8, 10, 100),
        );
        let capture = join_capture(handle);
        assert_eq!(capture.byte_count, input.len() as u64);
        assert_eq!(capture.line_count, 3);
        assert_eq!(capture.lines, vec!["alpha", "beta", "partial"]);
        assert!(capture.tail.len() <= 8);
        assert!(capture.tail_truncated);
    }

    #[test]
    fn tee_caps_stored_lines() {
        let input = b"one\ntwo\nthree\n";
        let handle = spawn_tee(
            io::Cursor::new(input.to_vec()),
            io::sink(),
            limits(100, 2, 100),
        );
        let capture = join_capture(handle);
        assert_eq!(capture.line_count, 3);
        assert_eq!(capture.lines, vec!["one", "two"]);
        assert_eq!(capture.dropped_line_count, 1);
    }

    #[test]
    fn tee_marks_truncated_lines_once_without_storing_contextless_fragments() {
        let input = b"abcdef";
        let handle = spawn_tee(
            io::Cursor::new(input.to_vec()),
            io::sink(),
            limits(100, 2, 3),
        );
        let capture = join_capture(handle);
        assert!(capture.lines.is_empty());
        assert_eq!(capture.truncated_line_count, 1);
    }

    #[cfg(unix)]
    fn shell(script: &str) -> Vec<OsString> {
        vec![
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from(script),
        ]
    }

    #[cfg(windows)]
    fn shell(script: &str) -> Vec<OsString> {
        vec![
            OsString::from("cmd.exe"),
            OsString::from("/C"),
            OsString::from(script),
        ]
    }

    #[test]
    fn zero_exit_is_preserved() {
        let command = shell(if cfg!(windows) { "exit /b 0" } else { "exit 0" });
        let run = run_command(&command, limits(10, 1, 10)).expect("shell runs");
        assert!(run.succeeded());
        assert_eq!(run.exit_code, 0);
    }

    #[test]
    fn nonzero_exit_is_preserved() {
        let command = shell(if cfg!(windows) { "exit /b 7" } else { "exit 7" });
        let run = run_command(&command, limits(10, 1, 10)).expect("shell runs");
        assert!(!run.succeeded());
        assert_eq!(run.exit_code, 7);
    }
}

//! Streaming `ord agent watch --all --json` subprocess helper for [`OrdClient`].

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;

use crate::model::{CliEnvelope, WatchEvent};

use super::{read_bounded, ClientError, OrdClient, ProcessHandle, MAX_STDERR_BYTES};

impl OrdClient {
    /// Streams NDJSON events from `ord agent watch --all --json` until all watched
    /// runs end or `handle` is cancelled, invoking `on_event` for each parsed event.
    pub(crate) fn stream_agent_watch_all_cancellable(
        &self,
        interval: &str,
        handle: &Arc<ProcessHandle>,
        mut on_event: impl FnMut(WatchEvent),
    ) -> Result<(), ClientError> {
        const LABEL: &str = "agent watch";
        const MAX_LINE_BYTES: usize = 1024 * 1024;
        if handle.is_cancelled() {
            return Err(ClientError::Cancelled {
                command: LABEL.to_owned(),
            });
        }

        let mut child = Command::new(&self.binary)
            .arg("-C")
            .arg(&self.repo_dir)
            .arg("--lock-timeout")
            .arg(&self.lock_timeout)
            .arg("--no-pager")
            .arg("--json")
            .args(["agent", "watch", "--all", "--interval", interval])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| ClientError::Spawn {
                binary: self.binary.display().to_string(),
                detail: err.to_string(),
            })?;

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();

        if !handle.attach(child) {
            return Err(ClientError::Cancelled {
                command: LABEL.to_owned(),
            });
        }

        let stderr_thread =
            stderr_pipe.map(|pipe| thread::spawn(move || read_bounded(pipe, MAX_STDERR_BYTES)));

        let mut envelope_err: Option<ClientError> = None;
        if let Some(pipe) = stdout_pipe {
            let mut reader = BufReader::new(pipe);
            let mut buf = Vec::new();
            loop {
                if handle.is_cancelled() {
                    break;
                }
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => break,
                    Ok(_) => {
                        if buf.len() > MAX_LINE_BYTES {
                            continue;
                        }
                        let line = String::from_utf8_lossy(&buf);
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if let Ok(ev) = serde_json::from_str::<WatchEvent>(trimmed)
                            && !ev.event.is_empty()
                        {
                            on_event(ev);
                        } else if let Ok(env) =
                            serde_json::from_str::<CliEnvelope<serde_json::Value>>(trimmed)
                            && !env.ok
                            && let Some(err) = env.error
                        {
                            envelope_err = Some(ClientError::Envelope {
                                command: LABEL.to_owned(),
                                error: err,
                            });
                        }
                    }
                    Err(_) => break,
                }
            }
        }

        let status = handle.reap().and_then(Result::ok);
        let (stderr_bytes, _) = match stderr_thread {
            Some(t) => t
                .join()
                .ok()
                .and_then(Result::ok)
                .unwrap_or_else(|| (Vec::new(), false)),
            None => (Vec::new(), false),
        };

        if handle.is_cancelled() {
            return Err(ClientError::Cancelled {
                command: LABEL.to_owned(),
            });
        }
        if let Some(err) = envelope_err {
            return Err(err);
        }
        if status.is_some_and(|s| !s.success()) {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            let detail = stderr.trim();
            return Err(ClientError::Protocol {
                command: LABEL.to_owned(),
                detail: if detail.is_empty() {
                    format!("exited with status {:?}", status.and_then(|s| s.code()))
                } else {
                    detail.to_owned()
                },
            });
        }
        Ok(())
    }
}

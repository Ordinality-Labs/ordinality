//! Background SIEM push forwarder that tails `events.jsonl`, tracks a
//! durable delivery offset, and pushes chained JSONL audit records to HTTPS
//! webhook (TLS 1.3) or syslog endpoints with exponential backoff.

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::jwks_cache::parse_host_port;
use super::siem_transport::SinkTransport;
use super::write_file_atomic;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const AUDIT_READER_BUF_BYTES: usize = 8 * 1024;
const CHECKPOINT_BATCH_RECORDS: u64 = 64;
const CHECKPOINT_FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const SIEM_STATE_SCHEMA: &str = "pqvcs/siem-forwarder-state/v1";

/// Configuration for the background SIEM audit push forwarder.
#[derive(Debug, Clone)]
pub struct SiemPushConfig {
    /// Path to the local `events.jsonl` audit log.
    pub audit_jsonl_path: PathBuf,
    /// Path to the durable offset state JSON file.
    pub state_file: PathBuf,
    /// Destination sink URL (`https://...`, `syslog+tls://host:port`, or `syslog://host:port`).
    pub sink_url: String,
    /// Optional `Authorization` header value (e.g. `Splunk <token>` or `Bearer <token>`).
    pub auth_header: Option<String>,
    /// Optional CA certificate file (PEM or DER) for verifying the collector TLS certificate.
    pub ca_cert_file: Option<String>,
    /// Interval between polling `events.jsonl` when caught up.
    pub poll_interval: Duration,
    /// Initial retry backoff duration after a transient delivery failure.
    pub initial_backoff: Duration,
    /// Maximum retry backoff duration.
    pub max_backoff: Duration,
    /// Per-request network timeout.
    pub request_timeout: Duration,
}

impl SiemPushConfig {
    /// Creates a new SIEM push configuration with production defaults.
    #[must_use]
    pub fn new(audit_jsonl_path: PathBuf, state_file: PathBuf, sink_url: String) -> Self {
        Self {
            audit_jsonl_path,
            state_file,
            sink_url,
            auth_header: None,
            ca_cert_file: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            initial_backoff: DEFAULT_INITIAL_BACKOFF,
            max_backoff: DEFAULT_MAX_BACKOFF,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }

    /// Validates the configured sink URL and header values.
    pub fn validate(&self) -> Result<(), String> {
        let _ = parse_sink_target(&self.sink_url)?;
        if let Some(auth) = &self.auth_header
            && auth.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        {
            return Err("SIEM auth_header contains invalid control characters".to_owned());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SinkTarget {
    Https {
        host: String,
        port: u16,
        authority: String,
        path: String,
    },
    SyslogTls {
        host: String,
        port: u16,
    },
    SyslogTcp {
        host: String,
        port: u16,
    },
}

fn parse_sink_target(url: &str) -> Result<SinkTarget, String> {
    let trimmed = url.trim();
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        if authority.is_empty()
            || authority.contains('@')
            || authority.chars().any(char::is_whitespace)
            || path.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        {
            return Err("SIEM https:// sink URL is malformed".to_owned());
        }
        let (host, port) = parse_host_port(authority)?;
        return Ok(SinkTarget::Https {
            host: host.to_owned(),
            port,
            authority: authority.to_owned(),
            path: path.to_owned(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("syslog+tls://") {
        let authority = rest.trim_end_matches('/');
        if authority.is_empty()
            || authority.contains('/')
            || authority.chars().any(char::is_whitespace)
        {
            return Err("SIEM syslog+tls:// sink URL is malformed".to_owned());
        }
        let (host, port) = parse_host_port(authority)?;
        return Ok(SinkTarget::SyslogTls {
            host: host.to_owned(),
            port: if authority.contains(':') { port } else { 6514 },
        });
    }
    if let Some(rest) = trimmed.strip_prefix("syslog://") {
        let authority = rest.trim_end_matches('/');
        if authority.is_empty()
            || authority.contains('/')
            || authority.chars().any(char::is_whitespace)
        {
            return Err("SIEM syslog:// sink URL is malformed".to_owned());
        }
        let (host, port) = parse_host_port(authority)?;
        return Ok(SinkTarget::SyslogTcp {
            host: host.to_owned(),
            port: if authority.contains(':') { port } else { 514 },
        });
    }
    Err("SIEM sink URL must use https://, syslog+tls://, or syslog://".to_owned())
}

#[derive(Debug, Clone, Default)]
struct ForwarderOffsetState {
    byte_offset: u64,
    last_revision: u64,
    delivered_count: u64,
}

impl ForwarderOffsetState {
    fn load(path: &Path) -> Self {
        let Ok(bytes) = fs::read(path) else {
            return Self::default();
        };
        let Ok(val) = serde_json::from_slice::<Value>(&bytes) else {
            return Self::default();
        };
        Self {
            byte_offset: val.get("byte_offset").and_then(Value::as_u64).unwrap_or(0),
            last_revision: val
                .get("last_revision")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            delivered_count: val
                .get("delivered_count")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        }
    }

    fn save(&self, path: &Path) -> Result<(), String> {
        let payload = json!({
            "schema": SIEM_STATE_SCHEMA,
            "byte_offset": self.byte_offset,
            "last_revision": self.last_revision,
            "delivered_count": self.delivered_count,
        });
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|err| format!("serialize SIEM forwarder state: {err}"))?;
        write_file_atomic(path, &bytes, false)
    }
}

/// Handle to a running background [`SiemPushForwarder`].
pub struct SiemForwarderHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl SiemForwarderHandle {
    /// Signals the background forwarder to stop and joins its thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for SiemForwarderHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Background SIEM audit log forwarder decoupled from the HTTPS request path.
pub struct SiemPushForwarder;

impl SiemPushForwarder {
    /// Validates `config` and spawns the background forwarder thread.
    pub fn spawn(config: SiemPushConfig) -> Result<SiemForwarderHandle, String> {
        config.validate()?;
        let target = parse_sink_target(&config.sink_url)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let join = thread::Builder::new()
            .name("siem-push-forwarder".to_owned())
            .spawn(move || {
                forwarder_loop(&config, &target, &stop_flag);
            })
            .map_err(|err| format!("spawn SIEM forwarder thread: {err}"))?;
        Ok(SiemForwarderHandle {
            stop,
            join: Some(join),
        })
    }
}

fn forwarder_loop(config: &SiemPushConfig, target: &SinkTarget, stop: &AtomicBool) {
    let mut state = ForwarderOffsetState::load(&config.state_file);
    let mut reader = AuditLogReader::new(config.audit_jsonl_path.clone());
    let mut transport = SinkTransport::new(target.clone(), config);
    let mut backoff = config.initial_backoff.max(Duration::from_millis(10));
    let mut pending_record: Option<(String, u64)> = None;
    let mut state_dirty = false;
    let mut unsaved_records: u64 = 0;
    let mut last_checkpoint_flush = Instant::now();

    let flush_checkpoint = |state: &ForwarderOffsetState,
                            dirty: &mut bool,
                            unsaved: &mut u64,
                            last_flush: &mut Instant| {
        if *dirty && state.save(&config.state_file).is_ok() {
            *dirty = false;
            *unsaved = 0;
            *last_flush = Instant::now();
        }
    };

    while !stop.load(Ordering::SeqCst) {
        let next_record = if let Some(record) = pending_record.take() {
            Ok(Some(record))
        } else {
            let prev_offset = state.byte_offset;
            let read_res = reader.read_next_complete_line(&mut state);
            if state.byte_offset != prev_offset {
                state_dirty = true;
            }
            read_res
        };

        match next_record {
            Ok(Some((line, next_offset))) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    state.byte_offset = next_offset;
                    state_dirty = true;
                    if last_checkpoint_flush.elapsed() >= CHECKPOINT_FLUSH_INTERVAL {
                        flush_checkpoint(
                            &state,
                            &mut state_dirty,
                            &mut unsaved_records,
                            &mut last_checkpoint_flush,
                        );
                    }
                    continue;
                }
                match transport.deliver(trimmed) {
                    Ok(()) => {
                        state.byte_offset = next_offset;
                        state.delivered_count = state.delivered_count.saturating_add(1);
                        if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                            && let Some(rev) = val.get("revision").and_then(Value::as_u64)
                        {
                            state.last_revision = rev;
                        }
                        state_dirty = true;
                        unsaved_records = unsaved_records.saturating_add(1);
                        if unsaved_records >= CHECKPOINT_BATCH_RECORDS
                            || last_checkpoint_flush.elapsed() >= CHECKPOINT_FLUSH_INTERVAL
                        {
                            flush_checkpoint(
                                &state,
                                &mut state_dirty,
                                &mut unsaved_records,
                                &mut last_checkpoint_flush,
                            );
                        }
                        backoff = config.initial_backoff.max(Duration::from_millis(10));
                    }
                    Err(_) => {
                        pending_record = Some((line, next_offset));
                        flush_checkpoint(
                            &state,
                            &mut state_dirty,
                            &mut unsaved_records,
                            &mut last_checkpoint_flush,
                        );
                        sleep_interruptible(backoff, stop);
                        backoff = backoff
                            .saturating_mul(2)
                            .min(config.max_backoff.max(backoff));
                    }
                }
            }
            Ok(None) => {
                flush_checkpoint(
                    &state,
                    &mut state_dirty,
                    &mut unsaved_records,
                    &mut last_checkpoint_flush,
                );
                sleep_interruptible(config.poll_interval, stop);
            }
            Err(_) => {
                flush_checkpoint(
                    &state,
                    &mut state_dirty,
                    &mut unsaved_records,
                    &mut last_checkpoint_flush,
                );
                sleep_interruptible(config.poll_interval, stop);
            }
        }
    }

    flush_checkpoint(
        &state,
        &mut state_dirty,
        &mut unsaved_records,
        &mut last_checkpoint_flush,
    );
}

struct AuditLogReader {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    #[cfg(unix)]
    file_id: Option<(u64, u64)>,
    pending: Vec<u8>,
}

impl AuditLogReader {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            reader: None,
            #[cfg(unix)]
            file_id: None,
            pending: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.reader = None;
        #[cfg(unix)]
        {
            self.file_id = None;
        }
        self.pending.clear();
    }

    fn ensure_open(&mut self, state: &mut ForwarderOffsetState) -> Result<bool, String> {
        if self.reader.is_some() {
            return Ok(true);
        }
        if !self.path.exists() {
            return Ok(false);
        }
        let mut file = File::open(&self.path)
            .map_err(|err| format!("open audit log {}: {err}", self.path.display()))?;
        let meta = file
            .metadata()
            .map_err(|err| format!("stat audit log {}: {err}", self.path.display()))?;
        let file_len = meta.len();
        if file_len < state.byte_offset {
            state.byte_offset = 0;
        }
        file.seek(SeekFrom::Start(state.byte_offset))
            .map_err(|err| format!("seek audit log: {err}"))?;
        #[cfg(unix)]
        {
            self.file_id = Some((meta.dev(), meta.ino()));
        }
        self.reader = Some(BufReader::with_capacity(AUDIT_READER_BUF_BYTES, file));
        self.pending.clear();
        Ok(true)
    }

    fn read_next_complete_line(
        &mut self,
        state: &mut ForwarderOffsetState,
    ) -> Result<Option<(String, u64)>, String> {
        for _ in 0..2 {
            if !self.ensure_open(state)? {
                return Ok(None);
            }
            let Some(reader) = self.reader.as_mut() else {
                return Ok(None);
            };
            match reader.read_until(b'\n', &mut self.pending) {
                Ok(0) => {
                    if self.check_truncation_or_rotation(state)? {
                        continue;
                    }
                    return Ok(None);
                }
                Ok(_) => {
                    if self.pending.last() == Some(&b'\n') {
                        let consumed = self.pending.len() as u64;
                        self.pending.pop();
                        let bytes = std::mem::take(&mut self.pending);
                        let line = match String::from_utf8(bytes) {
                            Ok(s) => s,
                            Err(_) => {
                                self.reset();
                                return Err("non-UTF-8 line in audit JSONL".to_owned());
                            }
                        };
                        return Ok(Some((line, state.byte_offset.saturating_add(consumed))));
                    }
                    // Incomplete trailing line without '\n': keep buffered bytes
                    // in `self.pending` and wait without advancing `byte_offset`.
                    return Ok(None);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    self.reset();
                    return Err(format!("read audit log: {err}"));
                }
            }
        }
        Ok(None)
    }

    fn check_truncation_or_rotation(
        &mut self,
        state: &mut ForwarderOffsetState,
    ) -> Result<bool, String> {
        let current_pos = state.byte_offset.saturating_add(self.pending.len() as u64);

        if let Some(reader) = self.reader.as_mut() {
            let open_len = reader
                .get_ref()
                .metadata()
                .map_err(|err| format!("stat open audit log {}: {err}", self.path.display()))?
                .len();
            if open_len < current_pos {
                // Audit log was truncated in place; reset durable offset to 0.
                state.byte_offset = 0;
                self.pending.clear();
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|err| format!("rewind truncated audit log: {err}"))?;
                return Ok(true);
            }
        }

        if let Ok(path_meta) = fs::metadata(&self.path) {
            #[cfg(unix)]
            {
                let path_id = (path_meta.dev(), path_meta.ino());
                if self.file_id != Some(path_id) {
                    // File at path was replaced (log rotation); reopen from 0.
                    state.byte_offset = 0;
                    self.reset();
                    return Ok(true);
                }
            }
            #[cfg(not(unix))]
            {
                if path_meta.len() < current_pos {
                    state.byte_offset = 0;
                    self.reset();
                    return Ok(true);
                }
            }
        }

        Ok(false)
    }
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

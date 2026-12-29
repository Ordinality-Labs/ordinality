//! Background SIEM push forwarder that tails `events.jsonl` with buffered I/O,
//! tracks a durable delivery offset, formats payloads (`raw`, `splunk_hec`,
//! `datadog`), pushes over persistent TLS 1.3 keep-alive connections, and
//! routes non-retryable or exhausted records to a local dead-letter file.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use super::observability::SiemMetrics;
use super::siem_transport::{parse_sink_target, DeliveryError, SiemTransport, SinkTarget};
use super::write_file_atomic;

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_INITIAL_BACKOFF: Duration = Duration::from_millis(500);
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_RETRIES: u32 = 5;
const DEFAULT_MAX_BATCH_RECORDS: usize = 16;
const DEFAULT_MAX_BATCH_BYTES: usize = 64 * 1024;
const TAIL_READER_CAPACITY: usize = 16 * 1024;
const CHECKPOINT_BATCH_RECORDS: u64 = 64;
const CHECKPOINT_FLUSH_INTERVAL: Duration = Duration::from_millis(500);
const SIEM_STATE_SCHEMA: &str = "pqvcs/siem-forwarder-state/v1";
const SIEM_DEAD_LETTER_SCHEMA: &str = "pqvcs/siem-dead-letter/v1";
const DEFAULT_SIEM_HOST: &str = "ordinality-appliance";
const DEFAULT_SIEM_SOURCE: &str = "ordinality-appliance";
const DEFAULT_SIEM_SOURCETYPE: &str = "ordinality:audit";
const DEFAULT_DATADOG_SERVICE: &str = "pqvcs-audit";

/// Payload serialization format for outbound HTTPS SIEM deliveries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiemPayloadFormat {
    /// Post each raw chained JSONL audit record as-is.
    Raw,
    /// Wrap each audit record in a Splunk HEC `/services/collector/event` envelope.
    SplunkHec,
    /// Wrap each audit record in a Datadog HTTP Logs Intake payload.
    Datadog,
}

impl SiemPayloadFormat {
    /// Parses a payload format name (`raw`, `splunk_hec`, `datadog`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "raw" => Ok(Self::Raw),
            "splunk_hec" | "splunk-hec" => Ok(Self::SplunkHec),
            "datadog" => Ok(Self::Datadog),
            other => Err(format!(
                "unsupported SIEM payload format `{other}` (expected raw, splunk_hec, or datadog)"
            )),
        }
    }

    /// Returns the canonical wire/configuration name for this format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::SplunkHec => "splunk_hec",
            Self::Datadog => "datadog",
        }
    }
}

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
    /// Optional explicit payload format. When `None`, auto-selects `splunk_hec`
    /// if the HTTPS webhook path ends with `/services/collector/event`, else `raw`.
    pub payload_format: Option<SiemPayloadFormat>,
    /// Optional local JSONL dead-letter path for non-retryable or retry-exhausted records.
    pub dead_letter_path: Option<PathBuf>,
    /// Maximum number of retries for retryable errors before routing a record to dead-letter.
    pub max_retries: u32,
    /// Maximum number of audit records per Splunk HEC micro-batch.
    pub max_batch_records: usize,
    /// Maximum payload bytes per Splunk HEC micro-batch.
    pub max_batch_bytes: usize,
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
            payload_format: None,
            dead_letter_path: None,
            max_retries: DEFAULT_MAX_RETRIES,
            max_batch_records: DEFAULT_MAX_BATCH_RECORDS,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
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

    /// Resolves the dead-letter JSONL file path (explicit override or sibling of `state_file`).
    #[must_use]
    pub fn resolved_dead_letter_path(&self) -> PathBuf {
        if let Some(path) = &self.dead_letter_path {
            return path.clone();
        }
        self.state_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(
                || PathBuf::from("siem-dead-letter.jsonl"),
                |parent| parent.join("siem-dead-letter.jsonl"),
            )
    }

    fn resolved_format(&self, target: &SinkTarget) -> SiemPayloadFormat {
        if let Some(fmt) = self.payload_format {
            return fmt;
        }
        if let SinkTarget::Https { path, .. } = target {
            let path_no_query = path.split('?').next().unwrap_or(path);
            if path_no_query
                .trim_end_matches('/')
                .ends_with("/services/collector/event")
            {
                return SiemPayloadFormat::SplunkHec;
            }
        }
        SiemPayloadFormat::Raw
    }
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

struct CheckpointBatcher {
    dirty: bool,
    unsaved_records: u64,
    last_flush: Instant,
}

impl CheckpointBatcher {
    fn new() -> Self {
        Self {
            dirty: false,
            unsaved_records: 0,
            last_flush: Instant::now(),
        }
    }

    fn record_progress(&mut self, count: u64, state: &ForwarderOffsetState, path: &Path) {
        self.dirty = true;
        self.unsaved_records = self.unsaved_records.saturating_add(count);
        if self.unsaved_records >= CHECKPOINT_BATCH_RECORDS
            || self.last_flush.elapsed() >= CHECKPOINT_FLUSH_INTERVAL
        {
            self.flush(state, path);
        }
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    fn flush(&mut self, state: &ForwarderOffsetState, path: &Path) {
        if self.dirty && state.save(path).is_ok() {
            self.dirty = false;
            self.unsaved_records = 0;
            self.last_flush = Instant::now();
        }
    }
}

/// Handle to a running background [`SiemPushForwarder`].
pub struct SiemForwarderHandle {
    stop: Arc<AtomicBool>,
    metrics: Arc<SiemMetrics>,
    join: Option<JoinHandle<()>>,
}

impl SiemForwarderHandle {
    pub(super) fn metrics(&self) -> Arc<SiemMetrics> {
        Arc::clone(&self.metrics)
    }

    pub(super) fn stop_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stop)
    }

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

struct RunningGuard(Arc<SiemMetrics>);

impl RunningGuard {
    fn new(metrics: Arc<SiemMetrics>) -> Self {
        metrics.set_running(true);
        Self(metrics)
    }
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.set_running(false);
    }
}

/// Background SIEM audit log forwarder decoupled from the HTTPS request path.
pub struct SiemPushForwarder;

impl SiemPushForwarder {
    /// Validates `config`, initializes TLS 1.3 client configuration once at
    /// startup, and spawns the background forwarder thread.
    pub fn spawn(config: SiemPushConfig) -> Result<SiemForwarderHandle, String> {
        config.validate()?;
        let target = parse_sink_target(&config.sink_url)?;
        let format = config.resolved_format(&target);
        let transport = SiemTransport::new(
            target,
            config.auth_header.clone(),
            config.ca_cert_file.as_deref(),
            config.request_timeout,
        )?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let metrics = Arc::new(SiemMetrics::new());
        let metrics_clone = Arc::clone(&metrics);
        // Mark running before spawn returns so immediate /readyz probes observe liveness.
        metrics.set_running(true);

        let join = thread::Builder::new()
            .name("siem-push-forwarder".to_owned())
            .spawn(move || {
                let _guard = RunningGuard::new(Arc::clone(&metrics_clone));
                forwarder_loop(&config, format, transport, &metrics_clone, &stop_flag);
            })
            .map_err(|err| {
                metrics.set_running(false);
                format!("spawn SIEM forwarder thread: {err}")
            })?;
        Ok(SiemForwarderHandle {
            stop,
            metrics,
            join: Some(join),
        })
    }
}

#[derive(Debug, Clone)]
struct QueuedRecord {
    raw_line: String,
    start_offset: u64,
    next_offset: u64,
}

#[derive(Debug, Clone)]
enum TailItem {
    Valid(QueuedRecord),
    InvalidUtf8 {
        raw_bytes: Vec<u8>,
        start_offset: u64,
        next_offset: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            None
        }
    }
}

struct TailReader {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    identity: Option<FileIdentity>,
    offset: u64,
    pending: Vec<u8>,
}

impl TailReader {
    fn new(path: PathBuf, initial_offset: u64) -> Self {
        Self {
            path,
            reader: None,
            identity: None,
            offset: initial_offset,
            pending: Vec::new(),
        }
    }

    fn reset(&mut self) {
        self.reader = None;
        self.identity = None;
        self.pending.clear();
    }

    fn ensure_open(&mut self, state: &mut ForwarderOffsetState) -> Result<bool, String> {
        if self.reader.is_some() {
            return Ok(true);
        }
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(format!("open audit log {}: {err}", self.path.display())),
        };
        let open_meta = file
            .metadata()
            .map_err(|err| format!("stat open audit log {}: {err}", self.path.display()))?;
        let open_len = open_meta.len();
        if open_len < state.byte_offset {
            state.byte_offset = 0;
        }
        file.seek(SeekFrom::Start(state.byte_offset))
            .map_err(|err| format!("seek audit log: {err}"))?;
        self.offset = state.byte_offset;
        self.identity = FileIdentity::from_metadata(&open_meta);
        self.reader = Some(BufReader::with_capacity(TAIL_READER_CAPACITY, file));
        self.pending.clear();
        Ok(true)
    }

    fn check_truncation_or_rotation(
        &mut self,
        state: &mut ForwarderOffsetState,
    ) -> Result<bool, String> {
        let current_pos = self.offset.saturating_add(self.pending.len() as u64);

        if let Some(reader) = self.reader.as_mut() {
            let open_len = reader
                .get_ref()
                .metadata()
                .map_err(|err| format!("stat open audit log {}: {err}", self.path.display()))?
                .len();
            if open_len < current_pos || open_len < state.byte_offset {
                state.byte_offset = 0;
                self.offset = 0;
                self.pending.clear();
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|err| format!("rewind truncated audit log: {err}"))?;
                return Ok(true);
            }
        }

        match fs::metadata(&self.path) {
            Ok(path_meta) => {
                let disk_id = FileIdentity::from_metadata(&path_meta);
                let rotated = disk_id.is_some() && disk_id != self.identity;
                let truncated =
                    path_meta.len() < current_pos || path_meta.len() < state.byte_offset;
                if rotated || truncated {
                    state.byte_offset = 0;
                    self.offset = 0;
                    self.reset();
                    return Ok(true);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.reset();
                return Ok(false);
            }
            Err(_) => {}
        }

        Ok(false)
    }

    fn read_next_item(
        &mut self,
        state: &mut ForwarderOffsetState,
    ) -> Result<Option<TailItem>, String> {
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
                    if !self.pending.ends_with(b"\n") {
                        // Incomplete trailing line; keep partial bytes in `pending` until `\n` arrives.
                        return Ok(None);
                    }
                    let raw = std::mem::take(&mut self.pending);
                    let consumed = raw.len() as u64;
                    let start_offset = self.offset;
                    let next_offset = start_offset.saturating_add(consumed);
                    self.offset = next_offset;

                    return match String::from_utf8(raw) {
                        Ok(line) => Ok(Some(TailItem::Valid(QueuedRecord {
                            raw_line: line,
                            start_offset,
                            next_offset,
                        }))),
                        Err(err) => Ok(Some(TailItem::InvalidUtf8 {
                            raw_bytes: err.into_bytes(),
                            start_offset,
                            next_offset,
                        })),
                    };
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

    fn current_file_len(&self) -> u64 {
        fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }
}

fn forwarder_loop(
    config: &SiemPushConfig,
    format: SiemPayloadFormat,
    mut transport: SiemTransport,
    metrics: &SiemMetrics,
    stop: &AtomicBool,
) {
    let mut state = ForwarderOffsetState::load(&config.state_file);
    let mut checkpoints = CheckpointBatcher::new();
    let dlq_path = config.resolved_dead_letter_path();
    let host = resolve_host_label();
    let mut tail = TailReader::new(config.audit_jsonl_path.clone(), state.byte_offset);
    let mut stashed_item: Option<TailItem> = None;

    update_byte_lag(&tail, &state, metrics);

    while !stop.load(Ordering::SeqCst) {
        let prev_offset = state.byte_offset;
        let first_item = if let Some(item) = stashed_item.take() {
            Ok(Some(item))
        } else {
            tail.read_next_item(&mut state)
        };
        if state.byte_offset != prev_offset {
            checkpoints.mark_dirty();
        }

        match first_item {
            Ok(Some(TailItem::InvalidUtf8 {
                raw_bytes,
                start_offset,
                next_offset,
            })) => {
                let err_msg = "non-UTF-8 line in audit JSONL";
                let lossy = String::from_utf8_lossy(&raw_bytes);
                route_to_dead_letter(&dlq_path, &lossy, err_msg, None, 1, start_offset, metrics);
                state.byte_offset = next_offset;
                checkpoints.mark_dirty();
                checkpoints.flush(&state, &config.state_file);
                update_byte_lag(&tail, &state, metrics);
            }
            Ok(Some(TailItem::Valid(first_rec))) => {
                if first_rec.raw_line.trim().is_empty() {
                    state.byte_offset = first_rec.next_offset;
                    checkpoints.record_progress(1, &state, &config.state_file);
                    update_byte_lag(&tail, &state, metrics);
                    continue;
                }

                let mut batch = vec![first_rec];
                if format == SiemPayloadFormat::SplunkHec && config.max_batch_records > 1 {
                    let mut batch_bytes = batch[0].raw_line.len();
                    while batch.len() < config.max_batch_records
                        && batch_bytes < config.max_batch_bytes
                    {
                        match tail.read_next_item(&mut state) {
                            Ok(Some(TailItem::Valid(rec))) => {
                                if rec.raw_line.trim().is_empty() {
                                    // Preserve offset advancement if blank lines appear between records.
                                    if let Some(last) = batch.last_mut() {
                                        last.next_offset = rec.next_offset;
                                    }
                                    continue;
                                }
                                batch_bytes = batch_bytes.saturating_add(rec.raw_line.len());
                                batch.push(rec);
                            }
                            Ok(Some(other @ TailItem::InvalidUtf8 { .. })) => {
                                stashed_item = Some(other);
                                break;
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                }

                deliver_batch_with_retries(
                    config,
                    format,
                    &host,
                    &dlq_path,
                    &mut transport,
                    &mut state,
                    &mut checkpoints,
                    &batch,
                    metrics,
                    stop,
                );
                update_byte_lag(&tail, &state, metrics);
            }
            Ok(None) => {
                checkpoints.flush(&state, &config.state_file);
                update_byte_lag(&tail, &state, metrics);
                sleep_interruptible(config.poll_interval, stop);
            }
            Err(err) => {
                checkpoints.flush(&state, &config.state_file);
                emit_stderr_log(
                    "error",
                    "audit_read_error",
                    None,
                    0,
                    state.byte_offset,
                    &err,
                );
                metrics.set_last_error(Some(err));
                sleep_interruptible(config.poll_interval, stop);
            }
        }
    }

    checkpoints.flush(&state, &config.state_file);
}

#[allow(clippy::too_many_arguments)]
fn deliver_batch_with_retries(
    config: &SiemPushConfig,
    format: SiemPayloadFormat,
    host: &str,
    dlq_path: &Path,
    transport: &mut SiemTransport,
    state: &mut ForwarderOffsetState,
    checkpoints: &mut CheckpointBatcher,
    batch: &[QueuedRecord],
    metrics: &SiemMetrics,
    stop: &AtomicBool,
) {
    let payload = format_batch_payload(format, host, batch);
    let mut backoff = config.initial_backoff.max(Duration::from_millis(10));
    let mut retries: u32 = 0;

    while !stop.load(Ordering::SeqCst) {
        match transport.send(payload.as_bytes()) {
            Ok(()) => {
                commit_delivered(config, state, checkpoints, batch, metrics);
                return;
            }
            Err(DeliveryError::NonRetryable { status, message }) => {
                if batch.len() > 1 {
                    // Isolate rejected records by replaying each record individually.
                    for rec in batch {
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        deliver_batch_with_retries(
                            config,
                            format,
                            host,
                            dlq_path,
                            transport,
                            state,
                            checkpoints,
                            std::slice::from_ref(rec),
                            metrics,
                            stop,
                        );
                    }
                    return;
                }
                let rec = &batch[0];
                route_to_dead_letter(
                    dlq_path,
                    rec.raw_line.trim(),
                    &message,
                    status,
                    retries.saturating_add(1),
                    rec.start_offset,
                    metrics,
                );
                state.byte_offset = rec.next_offset;
                checkpoints.mark_dirty();
                checkpoints.flush(state, &config.state_file);
                return;
            }
            Err(DeliveryError::Retryable { status, message }) => {
                checkpoints.flush(state, &config.state_file);
                metrics.inc_retryable_errors();
                metrics.set_last_error(Some(message.clone()));
                retries = retries.saturating_add(1);
                emit_stderr_log(
                    "warn",
                    "delivery_retryable_error",
                    status,
                    retries,
                    batch[0].start_offset,
                    &message,
                );
                if retries > config.max_retries {
                    for rec in batch {
                        route_to_dead_letter(
                            dlq_path,
                            rec.raw_line.trim(),
                            &format!("max retries exceeded: {message}"),
                            status,
                            retries,
                            rec.start_offset,
                            metrics,
                        );
                    }
                    if let Some(last) = batch.last() {
                        state.byte_offset = last.next_offset;
                        checkpoints.mark_dirty();
                        checkpoints.flush(state, &config.state_file);
                    }
                    return;
                }
                sleep_interruptible(backoff, stop);
                backoff = backoff
                    .saturating_mul(2)
                    .min(config.max_backoff.max(backoff));
            }
        }
    }
}

fn commit_delivered(
    config: &SiemPushConfig,
    state: &mut ForwarderOffsetState,
    checkpoints: &mut CheckpointBatcher,
    batch: &[QueuedRecord],
    metrics: &SiemMetrics,
) {
    let Some(last) = batch.last() else {
        return;
    };
    let count = batch.len() as u64;
    state.byte_offset = last.next_offset;
    state.delivered_count = state.delivered_count.saturating_add(count);
    for rec in batch {
        if let Ok(val) = serde_json::from_str::<Value>(rec.raw_line.trim())
            && let Some(rev) = val.get("revision").and_then(Value::as_u64)
        {
            state.last_revision = rev;
        }
    }
    checkpoints.record_progress(count, state, &config.state_file);
    metrics.inc_delivered(count);
    metrics.set_last_error(None);
}

fn format_batch_payload(format: SiemPayloadFormat, host: &str, batch: &[QueuedRecord]) -> String {
    let mut out = String::new();
    for (idx, rec) in batch.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&format_single_record(format, rec.raw_line.trim(), host));
    }
    out
}

fn format_single_record(format: SiemPayloadFormat, json_line: &str, host: &str) -> String {
    match format {
        SiemPayloadFormat::Raw => json_line.to_owned(),
        SiemPayloadFormat::SplunkHec => {
            let parsed = serde_json::from_str::<Value>(json_line);
            let time_secs = parsed
                .as_ref()
                .ok()
                .and_then(|v| v.get("timestamp_ms").and_then(Value::as_u64))
                .map_or_else(current_unix_secs_f64, |ms| ms as f64 / 1000.0);
            let event = parsed.unwrap_or_else(|_| Value::String(json_line.to_owned()));
            json!({
                "time": time_secs,
                "host": host,
                "source": DEFAULT_SIEM_SOURCE,
                "sourcetype": DEFAULT_SIEM_SOURCETYPE,
                "event": event,
            })
            .to_string()
        }
        SiemPayloadFormat::Datadog => {
            let event = serde_json::from_str::<Value>(json_line)
                .unwrap_or_else(|_| Value::String(json_line.to_owned()));
            json!({
                "ddsource": DEFAULT_SIEM_SOURCE,
                "service": DEFAULT_DATADOG_SERVICE,
                "hostname": host,
                "message": event,
            })
            .to_string()
        }
    }
}

fn route_to_dead_letter(
    dlq_path: &Path,
    record: &str,
    reason: &str,
    http_status: Option<u16>,
    attempts: u32,
    byte_offset: u64,
    metrics: &SiemMetrics,
) {
    metrics.inc_dead_letter();
    metrics.set_last_error(Some(reason.to_owned()));
    emit_stderr_log(
        "error",
        "delivery_dead_lettered",
        http_status,
        attempts,
        byte_offset,
        reason,
    );
    if let Err(err) =
        append_dead_letter_record(dlq_path, record, reason, http_status, attempts, byte_offset)
    {
        emit_stderr_log(
            "error",
            "dead_letter_write_failed",
            http_status,
            attempts,
            byte_offset,
            &err,
        );
    }
}

fn append_dead_letter_record(
    dlq_path: &Path,
    record: &str,
    reason: &str,
    http_status: Option<u16>,
    attempts: u32,
    byte_offset: u64,
) -> Result<(), String> {
    if let Some(parent) = dlq_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|err| format!("mkdir {}: {err}", parent.display()))?;
    }
    let entry = json!({
        "schema": SIEM_DEAD_LETTER_SCHEMA,
        "timestamp_ms": current_unix_ms(),
        "reason": reason,
        "http_status": http_status,
        "attempts": attempts,
        "byte_offset": byte_offset,
        "record": record,
    });
    let mut line = serde_json::to_string(&entry)
        .map_err(|err| format!("serialize SIEM dead-letter entry: {err}"))?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dlq_path)
        .map_err(|err| format!("open SIEM dead-letter file {}: {err}", dlq_path.display()))?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.flush())
        .map_err(|err| format!("write SIEM dead-letter file {}: {err}", dlq_path.display()))
}

fn emit_stderr_log(
    level: &str,
    event: &str,
    http_status: Option<u16>,
    attempts: u32,
    byte_offset: u64,
    error: &str,
) {
    let entry = json!({
        "timestamp_ms": current_unix_ms(),
        "level": level,
        "component": "siem_forwarder",
        "event": event,
        "http_status": http_status,
        "attempts": attempts,
        "byte_offset": byte_offset,
        "error": error,
    });
    eprintln!("{entry}");
}

fn update_byte_lag(tail: &TailReader, state: &ForwarderOffsetState, metrics: &SiemMetrics) {
    let file_len = tail.current_file_len();
    metrics.set_byte_lag(file_len.saturating_sub(state.byte_offset));
}

fn resolve_host_label() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_SIEM_HOST.to_owned())
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn current_unix_secs_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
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

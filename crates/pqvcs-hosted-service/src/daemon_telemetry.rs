//! Local bounded/redacted telemetry and independently checkpointed audit daemon.
//!
//! This service performs no network egress beyond its loopback mTLS listener.
//! Optional telemetry observations use only the fixed enum/digest shapes of the
//! operations contract. Mandatory audit events are canonical hash-chained
//! records; checkpoints are independently persisted and can be read without
//! exposing event payloads, credentials, paths, tenant names or free-form text.

use std::fs;
use std::path::PathBuf;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{HostedRequest, HostedResponse, PeerRole, ServiceHandler, TransportError};
use pqvcs_server_core::hosted_operations::{
    verify_audit_checkpoint, AlertSeverity, AuditAction, AuditChain, AuditEvent, AuditEventFact,
    AuditOutcome, CanaryKind, CanaryObservation, CanaryResult, Deployment, HostedOperationsError,
    MetricObservation, MetricPhase, MetricValue, OperationOutcome, OperationsObservation,
    RestrictedTrace, ServiceOperation, TraceEvent,
};
use pqvcs_server_core::rec_codec::{put_b, put_u64, Reader};

use crate::daemon_config::{
    hex_encode, read_bounded, scoped_retry_key, scoped_retry_payload_digest, write_immutable,
    write_private_atomic,
};
use crate::operations::FileOperationsSink;

/// Daemon discriminator accepted in `daemon`.
pub const TELEMETRY_DAEMON_KIND: &str = "telemetry";
/// Telemetry/audit request tag.
pub const TELEMETRY_REQUEST_TAG: &[u8] = b"pqvcs/m8/telemetry-request/v1\0";
/// Telemetry/audit response tag.
pub const TELEMETRY_RESPONSE_TAG: &[u8] = b"pqvcs/m8/telemetry-response/v1\0";
/// Canonical redacted observation record tag (same shape as FileOperationsSink).
pub const OBSERVATION_TAG: &[u8] = b"pqvcs/hosted-service/telemetry-record/v1\0";
const RETRY_TAG: &[u8] = b"pqvcs/m8/telemetry-retry/v1\0";
const RETRY_KEY_TAG: &[u8] = b"pqvcs/m8/telemetry-retry-key/v1\0";
const RETRY_PAYLOAD_TAG: &[u8] = b"pqvcs/m8/telemetry-retry-payload/v1\0";
const AUDIT_HEAD_TAG: &[u8] = b"pqvcs/m8/telemetry-audit-head/v1\0";

pub const ACTION_EMIT_OBSERVATION: u64 = 1;
pub const ACTION_APPEND_AUDIT: u64 = 2;
pub const ACTION_CHECKPOINT_AUDIT: u64 = 3;
pub const ACTION_READ_STATUS: u64 = 4;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let value = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(value.as_ref());
    out
}
fn malformed(field: &'static str) -> TransportError {
    TransportError::MalformedFrame(field)
}
fn rejected(code: &'static str) -> TransportError {
    TransportError::Rejected(code.to_owned())
}
fn pb(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), TransportError> {
    put_b(out, bytes).map_err(|_| malformed("bytes"))
}
fn rb(reader: &mut Reader<'_>, field: &'static str) -> Result<Vec<u8>, TransportError> {
    Ok(reader.b().map_err(|_| malformed(field))?.bytes.to_vec())
}
fn ru(reader: &mut Reader<'_>, field: &'static str) -> Result<u64, TransportError> {
    reader.u64().map_err(|_| malformed(field))
}
fn rk(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 48], TransportError> {
    reader.k().map_err(|_| malformed(field))
}
fn rd(reader: &mut Reader<'_>, field: &'static str) -> Result<[u8; 16], TransportError> {
    reader.d().map_err(|_| malformed(field))
}
fn finish(reader: &Reader<'_>, len: usize) -> Result<(), TransportError> {
    if reader.pos() == len {
        Ok(())
    } else {
        Err(malformed("trailing"))
    }
}
fn op_error(error: HostedOperationsError) -> TransportError {
    TransportError::Rejected(error.code().to_owned())
}

fn index<T: Copy>(all: &[T], value: u8, field: &'static str) -> Result<T, TransportError> {
    all.get(usize::from(value))
        .copied()
        .ok_or_else(|| malformed(field))
}

/// Encodes one fixed redacted operations observation. This is the exact local
/// record shape accepted by the daemon; it has no string/message fields.
pub fn encode_observation(observation: &OperationsObservation) -> Result<Vec<u8>, TransportError> {
    observation.validate().map_err(op_error)?;
    let mut out = Vec::from(OBSERVATION_TAG);
    match observation {
        OperationsObservation::Metric(metric) => {
            out.push(1);
            out.push(metric.operation as u8);
            out.push(metric.phase as u8);
            out.push(metric.result as u8);
            out.push(metric.deployment as u8);
            out.push(metric.severity as u8);
            match metric.value {
                MetricValue::DurationMs(value) => {
                    out.push(1);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                MetricValue::Count(value) => {
                    out.push(2);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                MetricValue::RatioMillipercent(value) => {
                    out.push(3);
                    out.extend_from_slice(&value.to_le_bytes());
                }
                MetricValue::AgeMs(value) => {
                    out.push(4);
                    out.extend_from_slice(&value.to_le_bytes());
                }
            }
            out.extend_from_slice(&metric.time_ms.to_le_bytes());
        }
        OperationsObservation::Trace(trace) => {
            out.push(2);
            out.extend_from_slice(&trace.correlation_id);
            out.push(trace.operation as u8);
            out.push(trace.phase as u8);
            out.push(trace.event as u8);
            out.push(trace.result as u8);
            out.extend_from_slice(&trace.time_ms.to_le_bytes());
        }
        OperationsObservation::Canary(canary) => {
            out.push(3);
            out.push(canary.kind as u8);
            out.push(canary.result as u8);
            out.extend_from_slice(&canary.correlation_id);
            out.extend_from_slice(&canary.proof_digest);
            out.extend_from_slice(&canary.audit_event_digest);
            out.extend_from_slice(&canary.latency_ms.to_le_bytes());
            out.extend_from_slice(&canary.deadline_ms.to_le_bytes());
            out.extend_from_slice(&canary.time_ms.to_le_bytes());
        }
    }
    if out.len() > 768 {
        return Err(malformed("observation"));
    }
    Ok(out)
}

fn take<const N: usize>(bytes: &[u8], cursor: &mut usize) -> Result<[u8; N], TransportError> {
    let end = cursor
        .checked_add(N)
        .ok_or_else(|| malformed("observation"))?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| malformed("observation"))?;
    *cursor = end;
    let mut out = [0u8; N];
    out.copy_from_slice(slice);
    Ok(out)
}
fn take_u64(bytes: &[u8], cursor: &mut usize) -> Result<u64, TransportError> {
    Ok(u64::from_le_bytes(take::<8>(bytes, cursor)?))
}
fn take_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, TransportError> {
    Ok(u32::from_le_bytes(take::<4>(bytes, cursor)?))
}

/// Decodes and validates one redacted observation record.
pub fn decode_observation(bytes: &[u8]) -> Result<OperationsObservation, TransportError> {
    if bytes.len() > 768 || !bytes.starts_with(OBSERVATION_TAG) {
        return Err(malformed("observation tag"));
    }
    let mut cursor = OBSERVATION_TAG.len();
    let one = take::<1>(bytes, &mut cursor)?[0];
    let operations = ServiceOperation::all();
    let phases = MetricPhase::all();
    let outcomes = OperationOutcome::all();
    let deployments = Deployment::all();
    let severities = AlertSeverity::all();
    let observation = match one {
        1 => {
            let operation = index(&operations, take::<1>(bytes, &mut cursor)?[0], "operation")?;
            let phase = index(&phases, take::<1>(bytes, &mut cursor)?[0], "phase")?;
            let result = index(&outcomes, take::<1>(bytes, &mut cursor)?[0], "result")?;
            let deployment = index(
                &deployments,
                take::<1>(bytes, &mut cursor)?[0],
                "deployment",
            )?;
            let severity = index(&severities, take::<1>(bytes, &mut cursor)?[0], "severity")?;
            let value_kind = take::<1>(bytes, &mut cursor)?[0];
            let value = match value_kind {
                1 => MetricValue::DurationMs(take_u64(bytes, &mut cursor)?),
                2 => MetricValue::Count(take_u64(bytes, &mut cursor)?),
                3 => MetricValue::RatioMillipercent(take_u32(bytes, &mut cursor)?),
                4 => MetricValue::AgeMs(take_u64(bytes, &mut cursor)?),
                _ => return Err(malformed("metric value")),
            };
            OperationsObservation::Metric(MetricObservation {
                operation,
                phase,
                result,
                deployment,
                severity,
                value,
                time_ms: take_u64(bytes, &mut cursor)?,
            })
        }
        2 => {
            let trace_events = [
                TraceEvent::Start,
                TraceEvent::Finish,
                TraceEvent::AlertStart,
                TraceEvent::AlertClear,
                TraceEvent::OwnerReviewRequired,
                TraceEvent::SampleMissing,
            ];
            OperationsObservation::Trace(RestrictedTrace {
                correlation_id: take::<16>(bytes, &mut cursor)?,
                operation: index(&operations, take::<1>(bytes, &mut cursor)?[0], "operation")?,
                phase: index(&phases, take::<1>(bytes, &mut cursor)?[0], "phase")?,
                event: index(&trace_events, take::<1>(bytes, &mut cursor)?[0], "event")?,
                result: index(&outcomes, take::<1>(bytes, &mut cursor)?[0], "result")?,
                time_ms: take_u64(bytes, &mut cursor)?,
            })
        }
        3 => {
            let kinds = [
                CanaryKind::Enrollment,
                CanaryKind::PolicyPublish,
                CanaryKind::Witness,
                CanaryKind::Archive,
                CanaryKind::Review,
                CanaryKind::Export,
                CanaryKind::Download,
                CanaryKind::Lifecycle,
            ];
            let results = [
                CanaryResult::Pass,
                CanaryResult::Fail,
                CanaryResult::Unknown,
            ];
            OperationsObservation::Canary(CanaryObservation {
                kind: index(&kinds, take::<1>(bytes, &mut cursor)?[0], "canary kind")?,
                result: index(&results, take::<1>(bytes, &mut cursor)?[0], "canary result")?,
                correlation_id: take::<16>(bytes, &mut cursor)?,
                proof_digest: take::<48>(bytes, &mut cursor)?,
                audit_event_digest: take::<48>(bytes, &mut cursor)?,
                latency_ms: take_u64(bytes, &mut cursor)?,
                deadline_ms: take_u64(bytes, &mut cursor)?,
                time_ms: take_u64(bytes, &mut cursor)?,
            })
        }
        _ => return Err(malformed("observation kind")),
    };
    if cursor != bytes.len() {
        return Err(malformed("observation trailing"));
    }
    observation.validate().map_err(op_error)?;
    Ok(observation)
}

/// Encodes a telemetry daemon request.
pub fn encode_request(action: u64, encode_fields: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut out = Vec::from(TELEMETRY_REQUEST_TAG);
    put_u64(&mut out, action);
    encode_fields(&mut out);
    out
}
/// Encodes a fixed digest field.
pub fn encode_key_field(out: &mut Vec<u8>, digest: &[u8; 48]) {
    let _ = put_b(out, digest);
}
/// Encodes a bounded byte field.
pub fn encode_bytes_field(out: &mut Vec<u8>, bytes: &[u8]) {
    let _ = put_b(out, bytes);
}
/// Encodes an integer field.
pub fn encode_u64_field(out: &mut Vec<u8>, value: u64) {
    put_u64(out, value);
}

#[derive(Debug, Clone, Copy)]
struct AuditHead {
    head: [u8; 48],
    count: u64,
    last_time: u64,
}
impl AuditHead {
    fn encode(self) -> Vec<u8> {
        let mut out = Vec::from(AUDIT_HEAD_TAG);
        let _ = put_b(&mut out, &self.head);
        put_u64(&mut out, self.count);
        put_u64(&mut out, self.last_time);
        out
    }
    fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut reader = Reader::new(bytes);
        reader
            .tag(AUDIT_HEAD_TAG)
            .map_err(|_| malformed("auditHead"))?;
        let head = rk(&mut reader, "head")?;
        let count = ru(&mut reader, "count")?;
        let last_time = ru(&mut reader, "lastTime")?;
        finish(&reader, bytes.len())?;
        Ok(Self {
            head,
            count,
            last_time,
        })
    }
}

/// Durable telemetry/audit service state.
#[derive(Debug)]
pub struct TelemetryDaemon {
    storage_dir: PathBuf,
    telemetry_capacity: u64,
}

impl TelemetryDaemon {
    /// Opens the durable local telemetry root.
    pub fn new(storage_dir: PathBuf) -> Result<Self, TransportError> {
        fs::create_dir_all(&storage_dir)
            .map_err(|_| rejected("ERR_M8_TELEMETRY_STORE_UNAVAILABLE"))?;
        Ok(Self {
            storage_dir,
            telemetry_capacity: 16 * 1024 * 1024,
        })
    }
    fn retry_path(&self, identity: &str, request: &HostedRequest) -> PathBuf {
        self.storage_dir
            .join("retries")
            .join(hex_encode(&scoped_retry_key(
                RETRY_KEY_TAG,
                identity,
                request,
            )))
    }
    fn audit_dir(&self, scope: &[u8; 48]) -> PathBuf {
        self.storage_dir.join("audit").join(hex_encode(scope))
    }
    fn read_retry(
        &self,
        identity: &str,
        request: &HostedRequest,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let bytes = match read_bounded(&self.retry_path(identity, request), 1_048_576) {
            Ok(bytes) => bytes,
            Err(_) => return Ok(None),
        };
        let mut reader = Reader::new(&bytes);
        reader
            .tag(RETRY_TAG)
            .map_err(|_| rejected("ERR_M8_TELEMETRY_RETRY_CORRUPT"))?;
        let payload_hash = rk(&mut reader, "payloadHash")?;
        let response = rb(&mut reader, "response")?;
        finish(&reader, bytes.len())?;
        if payload_hash != scoped_retry_payload_digest(RETRY_PAYLOAD_TAG, identity, request) {
            return Err(rejected("ERR_M8_TELEMETRY_REQUEST_CONFLICT"));
        }
        Ok(Some(response))
    }
    fn write_retry(
        &self,
        identity: &str,
        request: &HostedRequest,
        response: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = Vec::from(RETRY_TAG);
        pb(
            &mut record,
            &scoped_retry_payload_digest(RETRY_PAYLOAD_TAG, identity, request),
        )?;
        pb(&mut record, response)?;
        write_immutable(&self.retry_path(identity, request), &record, true)
            .map_err(|_| rejected("ERR_M8_TELEMETRY_RETRY_STORE_UNAVAILABLE"))?;
        Ok(())
    }

    fn response(action: u64) -> Vec<u8> {
        let mut out = Vec::from(TELEMETRY_RESPONSE_TAG);
        put_u64(&mut out, action);
        out
    }

    fn emit_observation(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let encoded = rb(reader, "observation")?;
        let observation = decode_observation(&encoded)?;
        let spool_path = self.storage_dir.join("telemetry.spool");
        let mut sink = FileOperationsSink::open(&spool_path, self.telemetry_capacity)
            .map_err(|_| rejected("ERR_M7_TELEMETRY_UNAVAILABLE"))?;
        pqvcs_server_core::hosted_operations::emit_operations_observation(&mut sink, &observation)
            .map_err(|error| TransportError::Rejected(error.code().to_owned()))?;
        let mut out = Self::response(ACTION_EMIT_OBSERVATION);
        pb(&mut out, &sha384(&encoded))?;
        put_u64(&mut out, sink.accepted_count());
        Ok(out)
    }

    fn audit_head_path(&self, scope: &[u8; 48]) -> PathBuf {
        self.audit_dir(scope).join("head")
    }
    fn audit_event_path(&self, scope: &[u8; 48], index: u64) -> PathBuf {
        self.audit_dir(scope).join(format!("{index:016x}.event"))
    }
    fn read_audit_chain(&self, scope: &[u8; 48]) -> Result<AuditChain, TransportError> {
        let head_bytes = read_bounded(&self.audit_head_path(scope), 256)
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let head = AuditHead::decode(&head_bytes)?;
        let mut events = Vec::new();
        for index in 1..=head.count {
            let bytes = read_bounded(&self.audit_event_path(scope, index), 4_096)
                .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
            events.push(AuditEvent::decode(&bytes).map_err(op_error)?);
        }
        let chain = AuditChain::replay(&events).map_err(op_error)?;
        if chain.head_digest() != &head.head || chain.event_count() != head.count {
            return Err(rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT"));
        }
        Ok(chain)
    }

    fn append_audit(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let fact = AuditEventFact {
            scope_digest: rk(reader, "scopeDigest")?,
            actor_alias: rd(reader, "actorAlias")?,
            request_digest: rk(reader, "requestDigest")?,
            action: match ru(reader, "action")? {
                1 => AuditAction::Enroll,
                2 => AuditAction::Amend,
                3 => AuditAction::PolicyPublish,
                4 => AuditAction::WitnessSubmit,
                5 => AuditAction::WitnessRepair,
                6 => AuditAction::EvidenceWrite,
                7 => AuditAction::Read,
                8 => AuditAction::Archive,
                9 => AuditAction::Export,
                10 => AuditAction::Download,
                11 => AuditAction::Retire,
                12 => AuditAction::Purge,
                13 => AuditAction::Restore,
                14 => AuditAction::AuditRead,
                15 => AuditAction::Lifecycle,
                _ => return Err(malformed("audit action")),
            },
            subject_digest: rk(reader, "subjectDigest")?,
            revision: ru(reader, "revision")?,
            outcome: match ru(reader, "outcome")? {
                1 => AuditOutcome::Accepted,
                2 => AuditOutcome::InertRetry,
                3 => AuditOutcome::Conflict,
                4 => AuditOutcome::DenyScope,
                5 => AuditOutcome::Incomplete,
                6 => AuditOutcome::Indeterminate,
                7 => AuditOutcome::Unavailable,
                8 => AuditOutcome::RetentionExpired,
                _ => return Err(malformed("audit outcome")),
            },
            time_ms: ru(reader, "time")?,
        };
        fact.validate().map_err(op_error)?;
        let scope = fact.scope_digest;
        let head_path = self.audit_head_path(&scope);
        let chain = if read_bounded(&head_path, 256).is_ok() {
            self.read_audit_chain(&scope)?
        } else {
            AuditChain::new(scope).map_err(op_error)?
        };
        let event = chain.prepare_event(fact).map_err(op_error)?;
        let next = chain.event_count().saturating_add(1);
        write_immutable(&self.audit_event_path(&scope, next), event.payload(), false)
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let head = AuditHead {
            head: *event.digest(),
            count: next,
            last_time: fact.time_ms,
        };
        write_private_atomic(&head_path, &head.encode())
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let mut out = Self::response(ACTION_APPEND_AUDIT);
        pb(&mut out, event.digest())?;
        pb(&mut out, event.payload())?;
        put_u64(&mut out, next);
        Ok(out)
    }

    fn checkpoint_audit(&self, reader: &mut Reader<'_>) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scopeDigest")?;
        let checkpoint_time = ru(reader, "checkpointTime")?;
        let chain = self.read_audit_chain(&scope)?;
        let checkpoint = chain.checkpoint(checkpoint_time).map_err(op_error)?;
        verify_audit_checkpoint(&chain, &checkpoint).map_err(op_error)?;
        let path = self
            .audit_dir(&scope)
            .join(format!("checkpoint-{:016x}", checkpoint.event_count()));
        write_immutable(path.as_path(), checkpoint.payload(), false)
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let mut out = Self::response(ACTION_CHECKPOINT_AUDIT);
        pb(&mut out, checkpoint.digest())?;
        pb(&mut out, checkpoint.payload())?;
        Ok(out)
    }

    fn status(&self) -> Result<Vec<u8>, TransportError> {
        let spool = self.storage_dir.join("telemetry.spool");
        let telemetry_bytes = fs::metadata(&spool)
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        let mut scopes = 0u64;
        let mut audit_events = 0u64;
        if let Ok(entries) = fs::read_dir(self.storage_dir.join("audit")) {
            for entry in entries.flatten() {
                let head = entry.path().join("head");
                if let Ok(bytes) = read_bounded(&head, 256) {
                    if let Ok(head) = AuditHead::decode(&bytes) {
                        scopes = scopes.saturating_add(1);
                        audit_events = audit_events.saturating_add(head.count);
                    }
                }
            }
        }
        let mut out = Self::response(ACTION_READ_STATUS);
        put_u64(&mut out, telemetry_bytes);
        put_u64(&mut out, scopes);
        put_u64(&mut out, audit_events);
        pb(&mut out, &sha384(&telemetry_bytes.to_be_bytes()))?;
        Ok(out)
    }

    fn dispatch(&self, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        let mut reader = Reader::new(payload);
        reader
            .tag(TELEMETRY_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        let action = ru(&mut reader, "action")?;
        let result = match action {
            ACTION_EMIT_OBSERVATION => self.emit_observation(&mut reader),
            ACTION_APPEND_AUDIT => self.append_audit(&mut reader),
            ACTION_CHECKPOINT_AUDIT => self.checkpoint_audit(&mut reader),
            ACTION_READ_STATUS => self.status(),
            _ => Err(malformed("action")),
        }?;
        finish(&reader, payload.len())?;
        Ok(result)
    }

    fn handle_request(
        &self,
        identity: &str,
        request: &HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if let Some(response) = self.read_retry(identity, request)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let response = self.dispatch(&request.payload)?;
        self.write_retry(identity, request, &response)?;
        HostedResponse::accepted(request.request_id.clone(), response)
    }
}

/// Mutex-serialized telemetry/audit service.
pub struct TelemetryService(std::sync::Mutex<TelemetryDaemon>);
impl TelemetryService {
    /// Creates a serialized service.
    pub fn new(daemon: TelemetryDaemon) -> Self {
        Self(std::sync::Mutex::new(daemon))
    }
}
impl ServiceHandler for TelemetryService {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle_authenticated(role, "", request)
    }
    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        if role != PeerRole::Client {
            return Err(TransportError::ScopeDenied);
        }
        match request.operation.as_str() {
            "archive" | "review" | "status" | "audit-read" => self
                .0
                .lock()
                .map_err(|_| rejected("ERR_M8_TELEMETRY_STORE_UNAVAILABLE"))?
                .handle_request(identity, &request),
            _ => Err(TransportError::UnknownFrame),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metric_observation_round_trips_and_validates_fixed_shape() {
        let observation = OperationsObservation::Metric(MetricObservation {
            operation: ServiceOperation::Archive,
            phase: MetricPhase::Storage,
            result: OperationOutcome::HostAccepted,
            deployment: Deployment::Active,
            severity: AlertSeverity::None,
            value: MetricValue::DurationMs(7),
            time_ms: 100,
        });
        let encoded = encode_observation(&observation).unwrap();
        assert_eq!(decode_observation(&encoded).unwrap(), observation);
        let mut trailing = encoded;
        trailing.push(0);
        assert!(decode_observation(&trailing).is_err());
    }

    #[test]
    fn audit_chain_persists_and_checkpoint_verifies() {
        let dir = std::env::temp_dir().join(format!("pqvcs-telemetry-test-{}", std::process::id()));
        let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
        let payload = encode_request(ACTION_APPEND_AUDIT, |out| {
            encode_key_field(out, &[1; 48]);
            let _ = put_b(out, &[2; 16]);
            encode_key_field(out, &[3; 48]);
            encode_u64_field(out, AuditAction::Archive.code());
            encode_key_field(out, &[4; 48]);
            encode_u64_field(out, 1);
            encode_u64_field(out, AuditOutcome::Accepted.code());
            encode_u64_field(out, 100);
        });
        let response = daemon.dispatch(&payload).unwrap();
        assert!(response.starts_with(TELEMETRY_RESPONSE_TAG));
        let checkpoint = encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
            encode_key_field(out, &[1; 48]);
            encode_u64_field(out, 100);
        });
        assert!(daemon.dispatch(&checkpoint).is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn distinct_peers_with_same_request_id_do_not_share_retries_or_conflict() {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-telemetry-peer-isolation-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let service = TelemetryService::new(TelemetryDaemon::new(dir.clone()).unwrap());
        let wire_a =
            pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "scope-a")
                .unwrap();
        let wire_b =
            pqvcs_hosted_net::HostedScope::new([2; 16], [2; 16], [2; 16], [2; 16], "scope-b")
                .unwrap();

        let status_payload = encode_request(ACTION_READ_STATUS, |_| {});
        let obs = OperationsObservation::Metric(MetricObservation {
            operation: ServiceOperation::Archive,
            phase: MetricPhase::Storage,
            result: OperationOutcome::HostAccepted,
            deployment: Deployment::Active,
            severity: AlertSeverity::None,
            value: MetricValue::DurationMs(11),
            time_ms: 200,
        });
        let obs_bytes = encode_observation(&obs).unwrap();
        let emit_payload = encode_request(ACTION_EMIT_OBSERVATION, |out| {
            encode_bytes_field(out, &obs_bytes);
        });

        let res_a = service
            .handle_authenticated(
                PeerRole::Client,
                "peer-a",
                HostedRequest {
                    scope: wire_a.clone(),
                    operation: "archive".into(),
                    request_id: b"shared-req-1".to_vec(),
                    expected_revision: 0,
                    payload: emit_payload.clone(),
                },
            )
            .unwrap();
        assert_eq!(res_a.outcome, "host-accepted");

        // peer-b using same request_id + different payload must succeed without conflict
        let res_b = service
            .handle_authenticated(
                PeerRole::Client,
                "peer-b",
                HostedRequest {
                    scope: wire_b.clone(),
                    operation: "status".into(),
                    request_id: b"shared-req-1".to_vec(),
                    expected_revision: 0,
                    payload: status_payload.clone(),
                },
            )
            .unwrap();
        assert_eq!(res_b.outcome, "host-accepted");
        assert_ne!(res_b.result, res_a.result);

        // peer-b using same request_id + same payload on wire_a must still be isolated by identity
        let res_b_same_payload = service
            .handle_authenticated(
                PeerRole::Client,
                "peer-b",
                HostedRequest {
                    scope: wire_a.clone(),
                    operation: "archive".into(),
                    request_id: b"shared-req-1".to_vec(),
                    expected_revision: 0,
                    payload: emit_payload.clone(),
                },
            )
            .unwrap();
        assert_eq!(res_b_same_payload.outcome, "host-accepted");

        // Same peer exact retry returns host-inert-retry
        let retry_a = service
            .handle_authenticated(
                PeerRole::Client,
                "peer-a",
                HostedRequest {
                    scope: wire_a.clone(),
                    operation: "archive".into(),
                    request_id: b"shared-req-1".to_vec(),
                    expected_revision: 0,
                    payload: emit_payload,
                },
            )
            .unwrap();
        assert_eq!(retry_a.outcome, "host-inert-retry");
        assert_eq!(retry_a.result, res_a.result);

        // Same peer mismatch returns conflict
        let conflict = service
            .handle_authenticated(
                PeerRole::Client,
                "peer-a",
                HostedRequest {
                    scope: wire_a,
                    operation: "archive".into(),
                    request_id: b"shared-req-1".to_vec(),
                    expected_revision: 0,
                    payload: status_payload,
                },
            )
            .unwrap_err();
        assert_eq!(conflict.code(), "ERR_NET_REJECTED");
        let _ = fs::remove_dir_all(dir);
    }
}

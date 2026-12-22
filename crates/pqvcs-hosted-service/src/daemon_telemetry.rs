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
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_server_ops::hosted_operations::{
    verify_audit_checkpoint, AlertSeverity, AuditAction, AuditChain, AuditEvent, AuditEventFact,
    AuditOutcome, CanaryKind, CanaryObservation, CanaryResult, Deployment, HostedOperationsError,
    MetricObservation, MetricPhase, MetricValue, OperationOutcome, OperationsObservation,
    RestrictedTrace, ServiceOperation, TraceEvent,
};

use crate::daemon_config::{
    create_private_dir_all, hex_encode, read_bounded, write_immutable, write_private_atomic,
};
use crate::ingress::canonical_scope_digest;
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
        create_private_dir_all(&storage_dir)
            .map_err(|_| rejected("ERR_M8_TELEMETRY_STORE_UNAVAILABLE"))?;
        Ok(Self {
            storage_dir,
            telemetry_capacity: 16 * 1024 * 1024,
        })
    }
    fn retry_key(identity: &str, expected_scope: &[u8; 48], request_id: &[u8]) -> [u8; 48] {
        let mut preimage = Vec::from(RETRY_KEY_TAG);
        let _ = put_b(&mut preimage, identity.as_bytes());
        let _ = put_b(&mut preimage, expected_scope);
        let _ = put_b(&mut preimage, request_id);
        sha384(&preimage)
    }
    fn retry_path(&self, retry_key: &[u8; 48]) -> PathBuf {
        self.storage_dir.join("retries").join(hex_encode(retry_key))
    }
    fn audit_dir(&self, scope: &[u8; 48]) -> PathBuf {
        self.storage_dir.join("audit").join(hex_encode(scope))
    }
    fn read_retry(
        &self,
        retry_key: &[u8; 48],
        payload: &[u8],
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let bytes = match read_bounded(&self.retry_path(retry_key), 1_048_576) {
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
        if payload_hash != sha384(payload) {
            return Err(rejected("ERR_M8_TELEMETRY_REQUEST_CONFLICT"));
        }
        Ok(Some(response))
    }
    fn write_retry(
        &self,
        retry_key: &[u8; 48],
        payload: &[u8],
        response: &[u8],
    ) -> Result<(), TransportError> {
        let mut record = Vec::from(RETRY_TAG);
        pb(&mut record, &sha384(payload))?;
        pb(&mut record, response)?;
        write_immutable(&self.retry_path(retry_key), &record, true)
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
        pqvcs_server_ops::hosted_operations::emit_operations_observation(&mut sink, &observation)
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
    /// Replays every persisted `.event` file for one scope from genesis to head.
    pub fn read_audit_chain(&self, scope: &[u8; 48]) -> Result<AuditChain, TransportError> {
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

    fn load_audit_chain_head(&self, scope: &[u8; 48]) -> Result<AuditChain, TransportError> {
        let head_bytes = read_bounded(&self.audit_head_path(scope), 256)
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let head = AuditHead::decode(&head_bytes)?;
        if head.count == 0 {
            return Err(rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT"));
        }
        let tip_bytes = read_bounded(&self.audit_event_path(scope, head.count), 4_096)
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let tip_event = AuditEvent::decode(&tip_bytes).map_err(op_error)?;
        let expected_genesis_prior = head.count == 1;
        let actual_genesis_prior = tip_event.prior_event_digest() == &[0u8; 48];
        if tip_event.digest() != &head.head
            || tip_event.fact().scope_digest != *scope
            || tip_event.fact().time_ms != head.last_time
            || expected_genesis_prior != actual_genesis_prior
        {
            return Err(rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT"));
        }
        AuditChain::from_verified_head(*scope, head.head, head.last_time, head.count)
            .map_err(op_error)
    }

    fn check_payload_scope(
        payload: &[u8],
        expected_scope: &[u8; 48],
    ) -> Result<(), TransportError> {
        let mut reader = Reader::new(payload);
        if reader.tag(TELEMETRY_REQUEST_TAG).is_err() {
            return Ok(());
        }
        let Ok(action) = reader.u64() else {
            return Ok(());
        };
        if matches!(action, ACTION_APPEND_AUDIT | ACTION_CHECKPOINT_AUDIT) {
            if let Ok(scope) = reader.k() {
                if scope != *expected_scope {
                    return Err(TransportError::ScopeDenied);
                }
            }
        }
        Ok(())
    }

    fn append_audit(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope_digest = rk(reader, "scopeDigest")?;
        if scope_digest != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let fact = AuditEventFact {
            scope_digest,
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
        let mut chain = match head_path.try_exists() {
            Ok(true) => self.load_audit_chain_head(&scope)?,
            Ok(false) => AuditChain::new(scope).map_err(op_error)?,
            Err(_) => return Err(rejected("ERR_M7_AUDIT_UNAVAILABLE")),
        };
        let event = chain.prepare_event(fact).map_err(op_error)?;
        chain.accept_committed(event.clone()).map_err(op_error)?;
        let next = chain.event_count();
        write_immutable(&self.audit_event_path(&scope, next), event.payload(), false)
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let head = AuditHead {
            head: *chain.head_digest(),
            count: next,
            last_time: chain.last_time_ms(),
        };
        write_private_atomic(&head_path, &head.encode())
            .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
        let mut out = Self::response(ACTION_APPEND_AUDIT);
        pb(&mut out, event.digest())?;
        pb(&mut out, event.payload())?;
        put_u64(&mut out, next);
        Ok(out)
    }

    fn checkpoint_audit(
        &self,
        reader: &mut Reader<'_>,
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let scope = rk(reader, "scopeDigest")?;
        if scope != *expected_scope {
            return Err(TransportError::ScopeDenied);
        }
        let checkpoint_time = ru(reader, "checkpointTime")?;
        let chain = self.load_audit_chain_head(&scope)?;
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

    fn dispatch(
        &self,
        payload: &[u8],
        expected_scope: &[u8; 48],
    ) -> Result<Vec<u8>, TransportError> {
        let mut reader = Reader::new(payload);
        reader
            .tag(TELEMETRY_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        let action = ru(&mut reader, "action")?;
        let result = match action {
            ACTION_EMIT_OBSERVATION => self.emit_observation(&mut reader),
            ACTION_APPEND_AUDIT => self.append_audit(&mut reader, expected_scope),
            ACTION_CHECKPOINT_AUDIT => self.checkpoint_audit(&mut reader, expected_scope),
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
        let expected_scope = canonical_scope_digest(&request.scope);
        Self::check_payload_scope(&request.payload, &expected_scope)?;
        let retry_key = Self::retry_key(identity, &expected_scope, &request.request_id);
        if let Some(response) = self.read_retry(&retry_key, &request.payload)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let response = self.dispatch(&request.payload, &expected_scope)?;
        self.write_retry(&retry_key, &request.payload, &response)?;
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
        let _ = fs::remove_dir_all(&dir);
        let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
        let scope = [1; 48];
        let payload = encode_request(ACTION_APPEND_AUDIT, |out| {
            encode_key_field(out, &scope);
            let _ = put_b(out, &[2; 16]);
            encode_key_field(out, &[3; 48]);
            encode_u64_field(out, AuditAction::Archive.code());
            encode_key_field(out, &[4; 48]);
            encode_u64_field(out, 1);
            encode_u64_field(out, AuditOutcome::Accepted.code());
            encode_u64_field(out, 100);
        });
        let response = daemon.dispatch(&payload, &scope).unwrap();
        assert!(response.starts_with(TELEMETRY_RESPONSE_TAG));
        let checkpoint = encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
            encode_key_field(out, &scope);
            encode_u64_field(out, 100);
        });
        assert!(daemon.dispatch(&checkpoint, &scope).is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mismatched_audit_payload_scope_is_denied_before_storage_or_retry() {
        let dir =
            std::env::temp_dir().join(format!("pqvcs-telemetry-scope-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
        let scope_a =
            pqvcs_hosted_net::HostedScope::new([1; 16], [1; 16], [1; 16], [1; 16], "scope-a")
                .unwrap();
        let scope_b =
            pqvcs_hosted_net::HostedScope::new([2; 16], [2; 16], [2; 16], [2; 16], "scope-b")
                .unwrap();
        let digest_a = canonical_scope_digest(&scope_a);
        let digest_b = canonical_scope_digest(&scope_b);
        assert_ne!(digest_a, digest_b);

        let append_b = encode_request(ACTION_APPEND_AUDIT, |out| {
            encode_key_field(out, &digest_b);
            let _ = put_b(out, &[2; 16]);
            encode_key_field(out, &[3; 48]);
            encode_u64_field(out, AuditAction::Archive.code());
            encode_key_field(out, &[4; 48]);
            encode_u64_field(out, 1);
            encode_u64_field(out, AuditOutcome::Accepted.code());
            encode_u64_field(out, 100);
        });
        let accepted_b = daemon
            .handle_request(
                "tenant-b",
                &HostedRequest {
                    scope: scope_b.clone(),
                    operation: "archive".into(),
                    request_id: b"shared-audit-req".to_vec(),
                    expected_revision: 0,
                    payload: append_b.clone(),
                },
            )
            .unwrap();
        assert_eq!(accepted_b.outcome, "host-accepted");

        // Tenant A using the same request_id on Scope A succeeds (retry key is namespaced).
        let append_a = encode_request(ACTION_APPEND_AUDIT, |out| {
            encode_key_field(out, &digest_a);
            let _ = put_b(out, &[5; 16]);
            encode_key_field(out, &[6; 48]);
            encode_u64_field(out, AuditAction::Archive.code());
            encode_key_field(out, &[7; 48]);
            encode_u64_field(out, 1);
            encode_u64_field(out, AuditOutcome::Accepted.code());
            encode_u64_field(out, 100);
        });
        let accepted_a = daemon
            .handle_request(
                "tenant-a",
                &HostedRequest {
                    scope: scope_a.clone(),
                    operation: "archive".into(),
                    request_id: b"shared-audit-req".to_vec(),
                    expected_revision: 0,
                    payload: append_a,
                },
            )
            .unwrap();
        assert_eq!(accepted_a.outcome, "host-accepted");

        // Cross-scope append and checkpoint from tenant-a (authenticated with Scope A, targeting Scope B)
        // must both return ScopeDenied before retry lookup or storage access.
        let checkpoint_b = encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
            encode_key_field(out, &digest_b);
            encode_u64_field(out, 100);
        });
        for (req_id, payload) in [
            (b"cross-append".as_slice(), append_b.clone()),
            (b"shared-audit-req".as_slice(), append_b),
            (b"cross-checkpoint".as_slice(), checkpoint_b.clone()),
            (b"shared-audit-req".as_slice(), checkpoint_b),
        ] {
            let err = daemon
                .handle_request(
                    "tenant-a",
                    &HostedRequest {
                        scope: scope_a.clone(),
                        operation: "archive".into(),
                        request_id: req_id.to_vec(),
                        expected_revision: 0,
                        payload,
                    },
                )
                .unwrap_err();
            assert_eq!(err, TransportError::ScopeDenied);
        }
        assert!(
            !daemon
                .retry_path(&TelemetryDaemon::retry_key(
                    "tenant-a",
                    &digest_a,
                    b"cross-append"
                ))
                .exists(),
            "mismatched audit request must not write retry cache"
        );
        // Scope B's audit chain remains untouched (count == 1).
        assert_eq!(daemon.read_audit_chain(&digest_b).unwrap().event_count(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    fn encode_append_request(scope: &[u8; 48], revision: u64, time_ms: u64) -> Vec<u8> {
        encode_request(ACTION_APPEND_AUDIT, |out| {
            encode_key_field(out, scope);
            let _ = put_b(out, &[2; 16]);
            encode_key_field(out, &[3; 48]);
            encode_u64_field(out, AuditAction::Archive.code());
            encode_key_field(out, &[4; 48]);
            encode_u64_field(out, revision);
            encode_u64_field(out, AuditOutcome::Accepted.code());
            encode_u64_field(out, time_ms);
        })
    }

    fn encode_checkpoint_request(scope: &[u8; 48], checkpoint_time_ms: u64) -> Vec<u8> {
        encode_request(ACTION_CHECKPOINT_AUDIT, |out| {
            encode_key_field(out, scope);
            encode_u64_field(out, checkpoint_time_ms);
        })
    }

    #[test]
    fn multi_event_append_and_checkpoint_pass_full_replay_verification() {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-telemetry-multi-event-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
        let scope = [11u8; 48];

        for i in 1..=5u64 {
            let response = daemon
                .dispatch(&encode_append_request(&scope, i, 1_000 + i * 10), &scope)
                .unwrap();
            let mut reader = Reader::new(&response);
            reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
            assert_eq!(reader.u64().unwrap(), ACTION_APPEND_AUDIT);
            let _digest = reader.k().unwrap();
            let _payload = reader.b().unwrap();
            assert_eq!(reader.u64().unwrap(), i);
            assert_eq!(reader.pos(), response.len());
        }

        let cp_response = daemon
            .dispatch(&encode_checkpoint_request(&scope, 1_100), &scope)
            .unwrap();
        let mut reader = Reader::new(&cp_response);
        reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
        assert_eq!(reader.u64().unwrap(), ACTION_CHECKPOINT_AUDIT);
        let cp_digest = reader.k().unwrap();
        let cp_payload = reader.b().unwrap().bytes.to_vec();
        assert_eq!(reader.pos(), cp_response.len());

        let checkpoint =
            pqvcs_server_core::hosted_operations::AuditCheckpoint::decode(&cp_payload).unwrap();
        assert_eq!(checkpoint.digest(), &cp_digest);
        assert_eq!(checkpoint.event_count(), 5);

        let replayed = daemon.read_audit_chain(&scope).unwrap();
        assert_eq!(replayed.event_count(), 5);
        assert_eq!(replayed.last_time_ms(), 1_050);
        verify_audit_checkpoint(&replayed, &checkpoint).unwrap();

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn head_and_tip_tampering_are_rejected_on_append_and_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-telemetry-tamper-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
        let scope = [22u8; 48];

        // Missing head fails checkpoint with ERR_M7_AUDIT_UNAVAILABLE.
        assert_eq!(
            daemon
                .dispatch(&encode_checkpoint_request(&scope, 1_000), &scope)
                .unwrap_err(),
            rejected("ERR_M7_AUDIT_UNAVAILABLE")
        );

        daemon
            .dispatch(&encode_append_request(&scope, 1, 1_000), &scope)
            .unwrap();
        daemon
            .dispatch(&encode_append_request(&scope, 2, 2_000), &scope)
            .unwrap();

        let head_path = daemon.audit_head_path(&scope);
        let tip_path = daemon.audit_event_path(&scope, 2);
        let original_head_bytes = fs::read(&head_path).unwrap();
        let original_head = AuditHead::decode(&original_head_bytes).unwrap();
        let original_tip_bytes = fs::read(&tip_path).unwrap();

        let next_append = encode_append_request(&scope, 3, 3_000);
        let checkpoint_req = encode_checkpoint_request(&scope, 3_000);

        // 1. Tampered head digest -> ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT.
        let mut bad_digest_head = original_head;
        bad_digest_head.head[0] ^= 0xff;
        write_private_atomic(&head_path, &bad_digest_head.encode()).unwrap();
        assert_eq!(
            daemon.dispatch(&next_append, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );
        assert_eq!(
            daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );

        // 2. Tampered head last_time -> ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT.
        let mut bad_time_head = original_head;
        bad_time_head.last_time += 1;
        write_private_atomic(&head_path, &bad_time_head.encode()).unwrap();
        assert_eq!(
            daemon.dispatch(&next_append, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );
        assert_eq!(
            daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );

        // 3. Zero head count -> ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT.
        let zero_count_head = AuditHead {
            head: [0u8; 48],
            count: 0,
            last_time: 0,
        };
        write_private_atomic(&head_path, &zero_count_head.encode()).unwrap();
        assert_eq!(
            daemon.dispatch(&next_append, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );
        assert_eq!(
            daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );

        // 4. Head pointing to missing tip event -> ERR_M7_AUDIT_UNAVAILABLE.
        let mut missing_tip_head = original_head;
        missing_tip_head.count = 99;
        write_private_atomic(&head_path, &missing_tip_head.encode()).unwrap();
        assert_eq!(
            daemon.dispatch(&next_append, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_UNAVAILABLE")
        );
        assert_eq!(
            daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_UNAVAILABLE")
        );

        // Restore valid head, then tamper the tip event file.
        write_private_atomic(&head_path, &original_head_bytes).unwrap();

        // 5. Replace tip event with valid event for event #1 (mismatched digest/time/prior).
        let first_event_bytes = fs::read(daemon.audit_event_path(&scope, 1)).unwrap();
        fs::write(&tip_path, &first_event_bytes).unwrap();
        assert_eq!(
            daemon.dispatch(&next_append, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );
        assert_eq!(
            daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT")
        );

        // 6. Remove tip event file -> ERR_M7_AUDIT_UNAVAILABLE.
        fs::remove_file(&tip_path).unwrap();
        assert_eq!(
            daemon.dispatch(&next_append, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_UNAVAILABLE")
        );
        assert_eq!(
            daemon.dispatch(&checkpoint_req, &scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_UNAVAILABLE")
        );

        // 7. Restore tip and verify retention capacity bound is enforced before writing.
        fs::write(&tip_path, &original_tip_bytes).unwrap();
        let max_count = pqvcs_server_core::hosted_operations::MAX_AUDIT_EVENTS_PER_SCOPE;
        let max_tip_path = daemon.audit_event_path(&scope, max_count);
        fs::write(&max_tip_path, &original_tip_bytes).unwrap();
        let at_capacity_head = AuditHead {
            head: original_head.head,
            count: max_count,
            last_time: original_head.last_time,
        };
        write_private_atomic(&head_path, &at_capacity_head.encode()).unwrap();
        assert_eq!(
            daemon.dispatch(&next_append, &scope).unwrap_err(),
            rejected("ERR_M7_OPERATIONS_CAPACITY")
        );
        assert!(
            !daemon.audit_event_path(&scope, max_count + 1).exists(),
            "capacity failure must not write a new event file"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn append_and_checkpoint_do_not_replay_earlier_event_files() {
        let dir = std::env::temp_dir().join(format!(
            "pqvcs-telemetry-o1-regression-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let daemon = TelemetryDaemon::new(dir.clone()).unwrap();
        let scope = [33u8; 48];
        let prior_count = 500u64;

        // Pre-populate only `head` and the single tip event file at index 500.
        // Earlier files (1..=499) are intentionally absent; full disk replay would fail.
        let prior_chain =
            AuditChain::from_verified_head(scope, [7u8; 48], 5_000, prior_count - 1).unwrap();
        let tip_event = prior_chain
            .prepare_event(AuditEventFact {
                scope_digest: scope,
                actor_alias: [2u8; 16],
                request_digest: [3u8; 48],
                action: AuditAction::Archive,
                subject_digest: [4u8; 48],
                revision: prior_count,
                outcome: AuditOutcome::Accepted,
                time_ms: 5_010,
            })
            .unwrap();
        write_immutable(
            &daemon.audit_event_path(&scope, prior_count),
            tip_event.payload(),
            false,
        )
        .unwrap();
        let head = AuditHead {
            head: *tip_event.digest(),
            count: prior_count,
            last_time: tip_event.fact().time_ms,
        };
        write_private_atomic(&daemon.audit_head_path(&scope), &head.encode()).unwrap();

        // Explicit full replay still requires historical files and fails as expected.
        assert_eq!(
            daemon.read_audit_chain(&scope).unwrap_err(),
            rejected("ERR_M7_AUDIT_UNAVAILABLE")
        );

        // Both append_audit and checkpoint_audit succeed in O(1) without reading 1..=499.
        let append_resp = daemon
            .dispatch(
                &encode_append_request(&scope, prior_count + 1, 5_020),
                &scope,
            )
            .unwrap();
        let mut reader = Reader::new(&append_resp);
        reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
        assert_eq!(reader.u64().unwrap(), ACTION_APPEND_AUDIT);
        let appended_digest = reader.k().unwrap();
        let _appended_payload = reader.b().unwrap();
        assert_eq!(reader.u64().unwrap(), prior_count + 1);

        let cp_resp = daemon
            .dispatch(&encode_checkpoint_request(&scope, 5_030), &scope)
            .unwrap();
        let mut cp_reader = Reader::new(&cp_resp);
        cp_reader.tag(TELEMETRY_RESPONSE_TAG).unwrap();
        assert_eq!(cp_reader.u64().unwrap(), ACTION_CHECKPOINT_AUDIT);
        let _cp_digest = cp_reader.k().unwrap();
        let cp_payload = cp_reader.b().unwrap().bytes.to_vec();
        let checkpoint =
            pqvcs_server_core::hosted_operations::AuditCheckpoint::decode(&cp_payload).unwrap();
        assert_eq!(checkpoint.event_count(), prior_count + 1);
        assert_eq!(checkpoint.head_digest(), &appended_digest);

        let _ = fs::remove_dir_all(dir);
    }
}

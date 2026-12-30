//! Local bounded/redacted telemetry and independently checkpointed audit daemon.
//!
//! This service performs no network egress beyond its loopback mTLS listener.
//! Optional telemetry observations use only the fixed enum/digest shapes of the
//! operations contract. Mandatory audit events are canonical hash-chained
//! records; checkpoints are independently persisted and can be read without
//! exposing event payloads, credentials, paths, tenant names or free-form text.

use std::path::PathBuf;

use pqvcs_hosted_net::{HostedRequest, HostedResponse, PeerRole, ServiceHandler, TransportError};
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader};
use pqvcs_server_hosted_ops::hosted_operations::{
    verify_audit_checkpoint, AlertSeverity, AuditAction, AuditChain, AuditEvent, AuditEventFact,
    AuditOutcome, CanaryKind, CanaryObservation, CanaryResult, Deployment, HostedOperationsError,
    MetricObservation, MetricPhase, MetricValue, OperationOutcome, OperationsObservation,
    RestrictedTrace, ServiceOperation, TraceEvent,
};
use pqvcs_wire::sha384;

use crate::daemon_config::{
    create_private_dir_all, hex_encode, read_bounded, write_immutable, write_private_atomic,
    ScopeLockTable,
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

fn malformed(field: &'static str) -> TransportError {
    TransportError::MalformedFrame(field)
}
#[doc(hidden)]
pub fn rejected(code: &'static str) -> TransportError {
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
#[doc(hidden)]
pub struct AuditHead {
    #[doc(hidden)]
    pub head: [u8; 48],
    #[doc(hidden)]
    pub count: u64,
    #[doc(hidden)]
    pub last_time: u64,
}
impl AuditHead {
    #[doc(hidden)]
    pub fn encode(self) -> Vec<u8> {
        let mut out = Vec::from(AUDIT_HEAD_TAG);
        let _ = put_b(&mut out, &self.head);
        put_u64(&mut out, self.count);
        put_u64(&mut out, self.last_time);
        out
    }
    #[doc(hidden)]
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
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
    #[doc(hidden)]
    pub fn retry_key(identity: &str, expected_scope: &[u8; 48], request_id: &[u8]) -> [u8; 48] {
        let mut preimage = Vec::from(RETRY_KEY_TAG);
        let _ = put_b(&mut preimage, identity.as_bytes());
        let _ = put_b(&mut preimage, expected_scope);
        let _ = put_b(&mut preimage, request_id);
        sha384(&preimage)
    }
    #[doc(hidden)]
    pub fn retry_path(&self, retry_key: &[u8; 48]) -> PathBuf {
        self.storage_dir.join("retries").join(hex_encode(retry_key))
    }
    #[doc(hidden)]
    pub fn audit_dir(&self, scope: &[u8; 48]) -> PathBuf {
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
        let created = write_immutable(&self.retry_path(retry_key), &record, true)
            .map_err(|_| rejected("ERR_M8_TELEMETRY_RETRY_STORE_UNAVAILABLE"))?;
        if !created && self.read_retry(retry_key, payload)?.as_deref() != Some(response) {
            return Err(rejected("ERR_M8_TELEMETRY_REQUEST_CONFLICT"));
        }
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
        pqvcs_server_hosted_ops::hosted_operations::emit_operations_observation(
            &mut sink,
            &observation,
        )
        .map_err(|error| TransportError::Rejected(error.code().to_owned()))?;
        let mut out = Self::response(ACTION_EMIT_OBSERVATION);
        pb(&mut out, &sha384(&encoded))?;
        put_u64(&mut out, sink.accepted_count());
        Ok(out)
    }

    #[doc(hidden)]
    pub fn audit_head_path(&self, scope: &[u8; 48]) -> PathBuf {
        self.audit_dir(scope).join("head")
    }
    #[doc(hidden)]
    pub fn audit_event_path(&self, scope: &[u8; 48], index: u64) -> PathBuf {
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
        if matches!(action, ACTION_APPEND_AUDIT | ACTION_CHECKPOINT_AUDIT)
            && let Ok(scope) = reader.k()
            && scope != *expected_scope
        {
            return Err(TransportError::ScopeDenied);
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

    fn status(&self, expected_scope: &[u8; 48]) -> Result<Vec<u8>, TransportError> {
        let telemetry_bytes = 0u64;
        let head_path = self.audit_head_path(expected_scope);
        let (scopes, audit_events) = match head_path.try_exists() {
            Ok(false) => (0u64, 0u64),
            Ok(true) => {
                let bytes = read_bounded(&head_path, 256)
                    .map_err(|_| rejected("ERR_M7_AUDIT_UNAVAILABLE"))?;
                let head = AuditHead::decode(&bytes)?;
                if head.count == 0 {
                    return Err(rejected("ERR_M7_AUDIT_CHAIN_MISMATCH_AFTER_COMMIT"));
                }
                (1u64, head.count)
            }
            Err(_) => return Err(rejected("ERR_M7_AUDIT_UNAVAILABLE")),
        };
        let mut out = Self::response(ACTION_READ_STATUS);
        put_u64(&mut out, telemetry_bytes);
        put_u64(&mut out, scopes);
        put_u64(&mut out, audit_events);
        pb(&mut out, &sha384(&telemetry_bytes.to_be_bytes()))?;
        Ok(out)
    }

    #[doc(hidden)]
    pub fn dispatch(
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
            ACTION_READ_STATUS => self.status(expected_scope),
            _ => Err(malformed("action")),
        }?;
        finish(&reader, payload.len())?;
        Ok(result)
    }

    fn peek_action(payload: &[u8]) -> Result<u64, TransportError> {
        let mut reader = Reader::new(payload);
        reader
            .tag(TELEMETRY_REQUEST_TAG)
            .map_err(|_| malformed("tag"))?;
        ru(&mut reader, "action")
    }

    fn is_read_only_action(action: u64) -> bool {
        action == ACTION_READ_STATUS
    }

    #[doc(hidden)]
    pub fn handle_request(
        &self,
        identity: &str,
        request: &HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        let expected_scope = canonical_scope_digest(&request.scope);
        Self::check_payload_scope(&request.payload, &expected_scope)?;
        let read_only = Self::peek_action(&request.payload)
            .map(Self::is_read_only_action)
            .unwrap_or(false);
        let retry_key = Self::retry_key(identity, &expected_scope, &request.request_id);
        if !read_only && let Some(response) = self.read_retry(&retry_key, &request.payload)? {
            return HostedResponse::new(request.request_id.clone(), "host-inert-retry", response);
        }
        let response = self.dispatch(&request.payload, &expected_scope)?;
        if !read_only {
            self.write_retry(&retry_key, &request.payload, &response)?;
        }
        HostedResponse::accepted(request.request_id.clone(), response)
    }
}

/// Scoped lock-striped telemetry/audit service with a dedicated spool mutex.
pub struct TelemetryService {
    daemon: TelemetryDaemon,
    scope_locks: ScopeLockTable,
    spool_lock: std::sync::Mutex<()>,
}
impl TelemetryService {
    /// Creates a scoped lock-striped telemetry/audit service.
    pub fn new(daemon: TelemetryDaemon) -> Self {
        Self {
            daemon,
            scope_locks: ScopeLockTable::new(),
            spool_lock: std::sync::Mutex::new(()),
        }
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
            "archive" | "review" | "status" | "audit-read" => {
                let expected_scope = canonical_scope_digest(&request.scope);
                match TelemetryDaemon::peek_action(&request.payload).ok() {
                    Some(ACTION_READ_STATUS) => self.daemon.handle_request(identity, &request),
                    Some(ACTION_EMIT_OBSERVATION) => {
                        let _guard = self
                            .spool_lock
                            .lock()
                            .map_err(|_| rejected("ERR_M8_TELEMETRY_STORE_UNAVAILABLE"))?;
                        self.daemon.handle_request(identity, &request)
                    }
                    _ => {
                        let _guard = self
                            .scope_locks
                            .write(&expected_scope)
                            .map_err(|_| rejected("ERR_M8_TELEMETRY_STORE_UNAVAILABLE"))?;
                        self.daemon.handle_request(identity, &request)
                    }
                }
            }
            _ => Err(TransportError::UnknownFrame),
        }
    }
}

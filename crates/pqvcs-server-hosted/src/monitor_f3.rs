//! Independent monitor unexpected-key (F3) alerts (task 4.14).
//!
//! The monitor core is sans-I/O: callers remain responsible for network,
//! clocks and cryptographic implementations.  It consumes already verified key
//! uses, binds them to the exact signed evidence bytes with the pinned native
//! hash, and durably records one exact alert for every verified key outside
//! the caller-verified expected set.  An alert is terminal until it is cleared
//! by either:
//!
//! * a signed `ord/f3-ack/1` acknowledgement whose signed header exactly
//!   matches one independently pinned trusted acknowledgement key, or
//! * exact recovery evidence accepted by the injected recovery verifier.
//!
//! The monitor's own key is never an acknowledgement key.  Alert bytes and
//! clearance bytes are immutable objects written before the mutable state is
//! compare-and-published.  Orphaned objects left by a crash before the state
//! publication are inert; referenced objects are reopened and hash-checked.
//!
//! Fork halt and stale cutoff are separate latches.  Neither acknowledging nor
//! recovering an alert clears either latch, and neither latch rewrites the
//! other.  Fork evidence is validated through the task-1.26 nested-evidence
//! rule before the first halt is latched.  The stale cutoff is a monotone
//! half-open lower bound on observation intervals: observations whose upper
//! bound is below it are stale.

use std::collections::BTreeSet;
use std::fmt;

use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, SignedHeader, TypedId, MAX_LIST_ITEMS, MAX_RECORD_BYTES,
};
use pqvcs_server_foundation::storage::{
    read_bounded_object, BoundedReadError, BoundedReadOptions, PublishMode, PublishReceipt,
    StorageFs, StoragePath,
};
use pqvcs_server_identity::identity_replay::NativeDigest;
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_ops::fork_evidence::{ForkEvidence, NestedLookup, MAX_ORIGIN_BYTES};
use pqvcs_server_proofs::intake_fence::Signed;

/// Exact unexpected-key acknowledgement signing context.
pub const F3_ACK_CONTEXT: &[u8] = b"ord/f3-ack/1\0";
/// Maximum number of live and cleared alert entries in one monitor state.
pub const MAX_F3_ALERTS: usize = 1_024;
/// Maximum exact signed evidence bytes carried by one alert.
pub const MAX_F3_EVIDENCE_BYTES: usize = MAX_RECORD_BYTES;
/// Maximum exact acknowledgement or recovery evidence bytes.
pub const MAX_F3_CLEARANCE_BYTES: usize = MAX_RECORD_BYTES;

const ALERT_TAG: &[u8] = b"pqvcs/monitor-f3/alert/v1\0";
const STATE_TAG: &[u8] = b"pqvcs/monitor-f3/state/v1\0";
const MAX_STATE_BYTES: usize = MAX_RECORD_BYTES;
const MAX_FORK_ROOT_BYTES: usize = 64;
const MAX_KEY_USES: usize = 64;
const MAX_EXPECTED_KEYS: usize = 1_024;

fn malformed() -> MonitorF3Error {
    MonitorF3Error::Malformed("encoding")
}

fn native_id<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    bytes: &[u8],
) -> Result<TypedId, MonitorF3Error> {
    let digest = digester
        .digest(algorithm.name(), bytes)
        .ok_or(MonitorF3Error::NativeHashUnavailable)?;
    if digest.len() == algorithm.width() {
        Ok(TypedId {
            alg: algorithm,
            digest,
        })
    } else {
        Err(MonitorF3Error::NativeHashUnavailable)
    }
}

fn encoded_id(id: &TypedId) -> Result<Vec<u8>, MonitorF3Error> {
    let mut out = Vec::new();
    put_id(&mut out, id)?;
    Ok(out)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

fn child(directory: &StoragePath, name: &str) -> Result<StoragePath, MonitorF3Error> {
    let mut bytes = directory.as_bytes();
    if !bytes.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(name.as_bytes());
    StoragePath::parse(&bytes).map_err(|_| MonitorF3Error::InvalidConfig("paths"))
}

fn header_bytes(header: &SignedHeader) -> Result<Vec<u8>, MonitorF3Error> {
    let mut out = Vec::new();
    header.encode(&mut out)?;
    Ok(out)
}

fn same_header(left: &SignedHeader, right: &SignedHeader) -> bool {
    left.profile == right.profile
        && left.algorithm == right.algorithm
        && left.key_ids == right.key_ids
}

fn same_pin(left: &MonitorF3Pin, right: &MonitorF3Pin) -> bool {
    left.domain == right.domain
        && left.operator == right.operator
        && left.roster_epoch == right.roster_epoch
        && left.native_hash == right.native_hash
        && same_header(&left.monitor_header, &right.monitor_header)
        && left.trusted_ack_headers.len() == right.trusted_ack_headers.len()
        && left
            .trusted_ack_headers
            .iter()
            .zip(&right.trusted_ack_headers)
            .all(|(left, right)| same_header(left, right))
}

fn decode_nested_header(bytes: &[u8]) -> Result<SignedHeader, MonitorF3Error> {
    let mut reader = Reader::new(bytes);
    let header = reader.signed_header()?;
    reader.finish()?;
    Ok(header)
}

/// A signed unexpected-key acknowledgement payload.
///
/// The exact alert ID already commits to the alert's domain, account,
/// monitor, subject, evidence, unexpected key and expected-key set.  The ack
/// therefore repeats only the scope fields needed for cheap rejection before
/// lookup: domain, exact alert and exact unexpected key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F3Ack {
    /// Trusted acknowledgement signed header.
    pub header: SignedHeader,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Exact alert being acknowledged.
    pub alert: TypedId,
    /// Exact unexpected key named by the alert.
    pub unexpected_key: [u8; 48],
}

impl F3Ack {
    /// Decodes one canonical acknowledgement signing payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(F3_ACK_CONTEXT)?;
        let header = r.signed_header()?;
        let domain = r.d()?;
        let alert = r.id()?;
        let unexpected_key = r.k()?;
        r.finish()?;
        Ok(Self {
            header,
            domain,
            alert,
            unexpected_key,
        })
    }

    /// Encodes the canonical acknowledgement signing payload.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(F3_ACK_CONTEXT);
        self.header.encode(&mut out)?;
        put_b(&mut out, &self.domain)?;
        put_id(&mut out, &self.alert)?;
        put_b(&mut out, &self.unexpected_key)?;
        Self::decode(&out)?;
        Ok(out)
    }

    /// Decodes `S(ack)` and checks package/header algorithm agreement.
    pub fn decode_signed(input: &[u8]) -> Result<Signed<Self>, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        let payload_span = r.b_max(MAX_RECORD_BYTES)?;
        let payload = Self::decode(payload_span.bytes)?;
        let algorithm = r.b()?;
        let signature = r.b_max(MAX_SIGNATURE_BYTES)?;
        r.finish()?;
        if algorithm.bytes.is_empty()
            || signature.bytes.is_empty()
            || algorithm.bytes != payload.header.algorithm
        {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                algorithm.start,
            ));
        }
        Ok(Signed {
            payload,
            payload_bytes: payload_span.bytes.to_vec(),
            algorithm: algorithm.bytes.to_vec(),
            signature: signature.bytes.to_vec(),
        })
    }

    /// Encodes `S(ack)` from canonical payload bytes and a caller signature.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, RecordError> {
        if signature.is_empty() || signature.len() > MAX_SIGNATURE_BYTES {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, 0));
        }
        let payload = self.encode()?;
        let mut out = Vec::new();
        put_b(&mut out, &payload)?;
        put_b(&mut out, &self.header.algorithm)?;
        put_b(&mut out, signature)?;
        let _ = Self::decode_signed(&out)?;
        Ok(out)
    }
}

fn validate_retained_ack(
    pin: &MonitorF3Pin,
    alert_id: &TypedId,
    alert: &F3Alert,
    bytes: &[u8],
) -> Result<(), MonitorF3Error> {
    let signed = F3Ack::decode_signed(bytes)?;
    if signed.payload_bytes != signed.payload.encode()?
        || signed.payload.domain != pin.domain
        || signed.payload.alert != *alert_id
        || signed.payload.unexpected_key != alert.unexpected_key
        || !pin
            .trusted_ack_headers
            .iter()
            .any(|header| same_header(header, &signed.payload.header))
    {
        return Err(MonitorF3Error::Conflict("clearance"));
    }
    Ok(())
}

/// Exact canonical unexpected-key alert preimage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F3Alert {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Account scope of the signed evidence; zero when the evidence is not account scoped.
    pub account: [u8; 16],
    /// Monitor operator that observed the key use.
    pub operator: [u8; 16],
    /// Roster epoch of the monitor pin.
    pub roster_epoch: u64,
    /// Native object ID of the exact signed evidence bytes.
    pub subject: TypedId,
    /// Verified key outside the expected set.
    pub unexpected_key: [u8; 48],
    /// Exact signature algorithm bytes associated with the key use.
    pub algorithm: Vec<u8>,
    /// Native digest of the canonical sorted expected-key list at the verification cut.
    pub expected_keys: TypedId,
    /// Exact signed evidence bytes.
    pub evidence: Vec<u8>,
}

impl F3Alert {
    /// Decodes one canonical alert preimage.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(ALERT_TAG)?;
        let domain = r.d()?;
        let account = r.d()?;
        let operator = r.d()?;
        let roster_epoch = r.u64()?;
        let subject = r.id()?;
        let unexpected_key = r.k()?;
        let algorithm = r.b()?;
        if algorithm.bytes.is_empty() {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                algorithm.start,
            ));
        }
        let expected_keys = r.id()?;
        let evidence = r.b_max(MAX_F3_EVIDENCE_BYTES)?;
        if evidence.bytes.is_empty() {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                evidence.start,
            ));
        }
        r.finish()?;
        Ok(Self {
            domain,
            account,
            operator,
            roster_epoch,
            subject,
            unexpected_key,
            algorithm: algorithm.bytes.to_vec(),
            expected_keys,
            evidence: evidence.bytes.to_vec(),
        })
    }

    /// Encodes one canonical alert preimage.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(ALERT_TAG);
        put_b(&mut out, &self.domain)?;
        put_b(&mut out, &self.account)?;
        put_b(&mut out, &self.operator)?;
        put_u64(&mut out, self.roster_epoch);
        put_id(&mut out, &self.subject)?;
        put_b(&mut out, &self.unexpected_key)?;
        put_b(&mut out, &self.algorithm)?;
        put_id(&mut out, &self.expected_keys)?;
        put_b(&mut out, &self.evidence)?;
        Self::decode(&out)?;
        Ok(out)
    }
}

/// One verified key use supplied by a cryptographic boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObservedKey {
    /// Exact typed Key_ID that verified.
    pub key_id: [u8; 48],
    /// Exact algorithm bytes for the verified signature.
    pub algorithm: Vec<u8>,
}

/// One exact signed-evidence observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUseObservation {
    /// Account scope of the evidence; zero for non-account evidence.
    pub account: [u8; 16],
    /// Caller-supplied native object ID; it must equal the recomputed evidence digest.
    pub subject: TypedId,
    /// Exact signed evidence bytes.
    pub evidence: Vec<u8>,
    /// Distinct verified keys, canonically sorted.
    pub verified_keys: Vec<ObservedKey>,
    /// Canonically sorted distinct expected Key_IDs at the verification cut.
    pub expected_keys: Vec<[u8; 48]>,
    /// Upper bound of the independent observation interval in milliseconds.
    pub observed_hi_ms: u64,
}

/// Trusted acknowledgement and monitor pin tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorF3Pin {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Monitor operator.
    pub operator: [u8; 16],
    /// Roster epoch.
    pub roster_epoch: u64,
    /// Native hash for evidence, alert and clearance IDs.
    pub native_hash: HashAlg,
    /// Exact monitor signed header. It is pinned but cannot clear alerts.
    pub monitor_header: SignedHeader,
    /// Independently trusted acknowledgement headers in canonical encoded-byte order.
    pub trusted_ack_headers: Vec<SignedHeader>,
}

impl MonitorF3Pin {
    /// Validates exact signed headers, active profiles, canonical ordering and key independence.
    pub fn validate(&self, active: &ProfileSet) -> Result<(), MonitorF3Error> {
        self.monitor_header.admit(active)?;
        self.validate_header_shape(&self.monitor_header)?;
        if self.trusted_ack_headers.is_empty() || self.trusted_ack_headers.len() > MAX_LIST_ITEMS {
            return Err(MonitorF3Error::InvalidConfig("trustedAckHeaders"));
        }
        let mut encoded = Vec::with_capacity(self.trusted_ack_headers.len());
        let mut used = BTreeSet::new();
        for header in &self.trusted_ack_headers {
            header.admit(active)?;
            self.validate_header_shape(header)?;
            let bytes = header_bytes(header)?;
            if encoded.last().is_some_and(|last| *last >= bytes) {
                return Err(MonitorF3Error::InvalidConfig("trustedAckHeaderOrder"));
            }
            encoded.push(bytes);
            for key in &header.key_ids {
                if !used.insert(*key) {
                    return Err(MonitorF3Error::InvalidConfig("trustedAckKeyReuse"));
                }
                if self.monitor_header.key_ids.contains(key) {
                    return Err(MonitorF3Error::InvalidConfig("monitorKeyCannotAck"));
                }
            }
        }
        Ok(())
    }

    fn validate_header_shape(&self, header: &SignedHeader) -> Result<(), MonitorF3Error> {
        let bytes = header_bytes(header)?;
        if !same_header(&decode_nested_header(&bytes)?, header) {
            return Err(MonitorF3Error::InvalidConfig("signedHeader"));
        }
        let expected = match header.profile {
            pqvcs_server_foundation::config::Profile::Strict => 1,
            pqvcs_server_foundation::config::Profile::Default => 2,
        };
        if header.algorithm.is_empty() || header.key_ids.len() != expected {
            return Err(MonitorF3Error::InvalidConfig("signedHeaderKeys"));
        }
        Ok(())
    }
}

/// Storage paths for monitor state and immutable evidence objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorF3Paths {
    state: StoragePath,
    alerts: StoragePath,
    clearances: StoragePath,
    forks: StoragePath,
}

impl MonitorF3Paths {
    /// Creates disjoint non-root path configuration.
    pub fn new(
        state: StoragePath,
        alerts: StoragePath,
        clearances: StoragePath,
        forks: StoragePath,
    ) -> Result<Self, MonitorF3Error> {
        if alerts.is_root()
            || clearances.is_root()
            || forks.is_root()
            || state == alerts
            || state == clearances
            || state == forks
            || alerts == clearances
            || alerts == forks
            || clearances == forks
        {
            return Err(MonitorF3Error::InvalidConfig("paths"));
        }
        Ok(Self {
            state,
            alerts,
            clearances,
            forks,
        })
    }

    /// Mutable state object.
    pub fn state(&self) -> &StoragePath {
        &self.state
    }

    fn object(directory: &StoragePath, id: &TypedId) -> Result<StoragePath, MonitorF3Error> {
        let alg = std::str::from_utf8(id.alg.name())
            .map_err(|_| MonitorF3Error::InvalidConfig("hashAlgorithm"))?;
        child(
            &child(directory, alg)?,
            &format!("{}.bin", hex_bytes(&id.digest)),
        )
    }

    fn alert(&self, id: &TypedId) -> Result<StoragePath, MonitorF3Error> {
        Self::object(&self.alerts, id)
    }

    fn clearance(&self, id: &TypedId) -> Result<StoragePath, MonitorF3Error> {
        Self::object(&self.clearances, id)
    }

    fn fork(&self, id: &TypedId) -> Result<StoragePath, MonitorF3Error> {
        Self::object(&self.forks, id)
    }
}

/// Terminal alert clearance state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum F3AlertStatus {
    /// Alert is active.
    Active,
    /// Alert was cleared by an independently trusted signed ack.
    ClearedByAck,
    /// Alert was cleared by exact verified recovery evidence.
    ClearedByRecovery,
}

impl F3AlertStatus {
    const fn wire(self) -> u64 {
        match self {
            Self::Active => 1,
            Self::ClearedByAck => 2,
            Self::ClearedByRecovery => 3,
        }
    }

    fn from_wire(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Active),
            2 => Some(Self::ClearedByAck),
            3 => Some(Self::ClearedByRecovery),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AlertEntry {
    alert: TypedId,
    status: F3AlertStatus,
    clearance: Option<TypedId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ForkState {
    evidence: TypedId,
    origin: Vec<u8>,
    size: u64,
    left_root: Vec<u8>,
    right_root: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DurableState {
    pin: MonitorF3Pin,
    stale_cutoff_ms: u64,
    fork: Option<ForkState>,
    entries: Vec<AlertEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingState {
    receipt: PublishReceipt,
    candidate: DurableState,
}

fn reserved_fork(pin: &MonitorF3Pin) -> ForkState {
    ForkState {
        evidence: TypedId {
            alg: pin.native_hash,
            digest: vec![0; pin.native_hash.width()],
        },
        origin: vec![0; MAX_ORIGIN_BYTES],
        size: u64::MAX,
        left_root: vec![0; MAX_FORK_ROOT_BYTES],
        right_root: vec![1; MAX_FORK_ROOT_BYTES],
    }
}

fn encode_optional_id(out: &mut Vec<u8>, id: Option<&TypedId>) -> Result<(), MonitorF3Error> {
    match id {
        Some(id) => put_b(out, &encoded_id(id)?)?,
        None => put_b(out, &[])?,
    }
    Ok(())
}

fn decode_optional_id(bytes: &[u8]) -> Result<Option<TypedId>, MonitorF3Error> {
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut reader = Reader::new(bytes);
    let id = reader.id()?;
    reader.finish()?;
    Ok(Some(id))
}

impl DurableState {
    fn encode(&self) -> Result<Vec<u8>, MonitorF3Error> {
        let mut out = Vec::from(STATE_TAG);
        put_b(&mut out, &self.pin.domain)?;
        put_b(&mut out, &self.pin.operator)?;
        put_u64(&mut out, self.pin.roster_epoch);
        put_b(&mut out, self.pin.native_hash.name())?;
        self.pin.monitor_header.encode(&mut out)?;
        put_n(&mut out, self.pin.trusted_ack_headers.len())?;
        let mut headers = Vec::new();
        for header in &self.pin.trusted_ack_headers {
            headers.push(header_bytes(header)?);
        }
        headers.sort();
        for header in headers {
            put_b(&mut out, &header)?;
        }
        put_u64(&mut out, self.stale_cutoff_ms);
        match &self.fork {
            None => put_u64(&mut out, 0),
            Some(fork) => {
                put_u64(&mut out, 1);
                put_id(&mut out, &fork.evidence)?;
                put_b(&mut out, &fork.origin)?;
                put_u64(&mut out, fork.size);
                put_b(&mut out, &fork.left_root)?;
                put_b(&mut out, &fork.right_root)?;
            }
        }
        put_n(&mut out, self.entries.len())?;
        let mut previous: Option<TypedId> = None;
        for entry in &self.entries {
            if previous.as_ref().is_some_and(|prior| *prior >= entry.alert) {
                return Err(MonitorF3Error::InvalidState("entryOrder"));
            }
            previous = Some(entry.alert.clone());
            put_id(&mut out, &entry.alert)?;
            put_u64(&mut out, entry.status.wire());
            encode_optional_id(&mut out, entry.clearance.as_ref())?;
        }
        if out.len() > MAX_STATE_BYTES {
            return Err(MonitorF3Error::RetentionExhausted {
                count: self.entries.len(),
            });
        }
        Ok(out)
    }

    fn decode(input: &[u8], active: &ProfileSet) -> Result<Self, MonitorF3Error> {
        check_record_size(input)?;
        if input.len() > MAX_STATE_BYTES {
            return Err(MonitorF3Error::InvalidState("bytes"));
        }
        let mut r = Reader::new(input);
        r.tag(STATE_TAG)?;
        let domain = r.d()?;
        let operator = r.d()?;
        let roster_epoch = r.u64()?;
        let native_span = r.b()?;
        let native_hash = if native_span.bytes == b"sha384" {
            HashAlg::Sha384
        } else if native_span.bytes == b"sha512" {
            HashAlg::Sha512
        } else {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, native_span.start).into());
        };
        let monitor_header = r.signed_header()?;
        let header_count = r.count(8)?;
        let mut trusted_ack_headers = Vec::with_capacity(header_count);
        let mut previous_header: Option<Vec<u8>> = None;
        for _ in 0..header_count {
            let nested = r.b()?;
            if previous_header
                .as_ref()
                .is_some_and(|prior| prior.as_slice() >= nested.bytes)
            {
                return Err(RecordError::new(RecordErrorKind::InvalidValue, nested.start).into());
            }
            previous_header = Some(nested.bytes.to_vec());
            trusted_ack_headers.push(decode_nested_header(nested.bytes)?);
        }
        let stale_cutoff_ms = r.u64()?;
        let fork = match r.u64_in(&[0, 1])? {
            0 => None,
            _ => {
                let evidence = r.id()?;
                let origin = r.b()?.bytes.to_vec();
                let size = r.u64()?;
                let left_root = r.b()?.bytes.to_vec();
                let right_root = r.b()?.bytes.to_vec();
                if origin.is_empty()
                    || left_root.is_empty()
                    || right_root.is_empty()
                    || left_root == right_root
                    || left_root.len() > MAX_FORK_ROOT_BYTES
                    || right_root.len() > MAX_FORK_ROOT_BYTES
                {
                    return Err(RecordError::new(RecordErrorKind::InvalidValue, r.pos()).into());
                }
                Some(ForkState {
                    evidence,
                    origin,
                    size,
                    left_root,
                    right_root,
                })
            }
        };
        let entry_count = r.count(16)?;
        if entry_count > MAX_F3_ALERTS {
            return Err(RecordError::new(RecordErrorKind::Malformed, r.pos()).into());
        }
        let mut entries = Vec::with_capacity(entry_count);
        let mut previous: Option<TypedId> = None;
        for _ in 0..entry_count {
            let alert = r.id()?;
            if previous.as_ref().is_some_and(|prior| *prior >= alert) {
                return Err(RecordError::new(RecordErrorKind::InvalidValue, r.pos()).into());
            }
            previous = Some(alert.clone());
            let status_at = r.pos();
            let status = F3AlertStatus::from_wire(r.u64()?)
                .ok_or(RecordError::new(RecordErrorKind::InvalidValue, status_at))?;
            let clearance = decode_optional_id(r.b()?.bytes)?;
            if (status == F3AlertStatus::Active) == clearance.is_some() {
                return Err(RecordError::new(RecordErrorKind::InvalidValue, r.pos()).into());
            }
            entries.push(AlertEntry {
                alert,
                status,
                clearance,
            });
        }
        r.finish()?;
        let pin = MonitorF3Pin {
            domain,
            operator,
            roster_epoch,
            native_hash,
            monitor_header,
            trusted_ack_headers,
        };
        pin.validate(active)?;
        Ok(Self {
            pin,
            stale_cutoff_ms,
            fork,
            entries,
        })
    }
}

/// Injected verification boundary for acknowledgement signatures.
pub trait F3SignatureVerifier {
    /// Verifies `signature` over exact canonical `payload` bytes.
    fn verify_f3_signature(&self, payload: &[u8], algorithm: &[u8], signature: &[u8]) -> bool;
}

impl<F> F3SignatureVerifier for F
where
    F: Fn(&[u8], &[u8], &[u8]) -> bool,
{
    fn verify_f3_signature(&self, payload: &[u8], algorithm: &[u8], signature: &[u8]) -> bool {
        self(payload, algorithm, signature)
    }
}

/// Injected verification boundary for exact recovery evidence.
pub trait F3RecoveryVerifier {
    /// Whether `evidence` authoritatively clears the exact alert preimage.
    fn verify_f3_recovery(&self, alert_preimage: &[u8], evidence: &[u8]) -> bool;
}

impl<F> F3RecoveryVerifier for F
where
    F: Fn(&[u8], &[u8]) -> bool,
{
    fn verify_f3_recovery(&self, alert_preimage: &[u8], evidence: &[u8]) -> bool {
        self(alert_preimage, evidence)
    }
}

/// Monitor failure with stable machine-readable codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorF3Error {
    /// Configuration is internally inconsistent.
    InvalidConfig(&'static str),
    /// Canonical record decoding failed.
    Codec(RecordError),
    /// Input is malformed or not canonical.
    Malformed(&'static str),
    /// Durable state is malformed or semantically invalid.
    InvalidState(&'static str),
    /// A required immutable object is missing or incomplete.
    Incomplete(&'static str),
    /// Retained bytes conflict with their exact ID or scope.
    Conflict(&'static str),
    /// The observation predates the independent stale cutoff.
    StaleObservation {
        /// Observation upper bound.
        observed_hi_ms: u64,
        /// Current stale cutoff.
        cutoff_ms: u64,
    },
    /// Stale cutoff moved backwards.
    StaleCutoffRegression {
        /// Current cutoff.
        current_ms: u64,
        /// Rejected candidate.
        candidate_ms: u64,
    },
    /// A fork is already halted; later evidence cannot replace the first exact evidence.
    ForkHalted,
    /// Bounded alert retention is full.
    RetentionExhausted {
        /// Current or candidate entry count.
        count: usize,
    },
    /// The named alert is absent.
    UnknownAlert,
    /// The alert is already terminally cleared by different evidence.
    AlreadyCleared,
    /// The acknowledgement is not signed by an independently trusted pinned key.
    UntrustedAck,
    /// Acknowledgement or recovery evidence did not verify or does not exactly bind the alert.
    InvalidClearance,
    /// Native digest implementation was unavailable or returned the wrong width.
    NativeHashUnavailable,
    /// Storage failed.
    Storage(StorageFailure),
}

impl MonitorF3Error {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_MONITOR_F3_CONFIG",
            Self::Codec(error) => error.kind.code(),
            Self::Malformed(_) => "ERR_MONITOR_F3_MALFORMED",
            Self::InvalidState(_) => "ERR_MONITOR_F3_STATE",
            Self::Incomplete(_) => "ERR_MONITOR_F3_INCOMPLETE",
            Self::Conflict(_) => "ERR_MONITOR_F3_CONFLICT",
            Self::StaleObservation { .. } => "ERR_MONITOR_F3_STALE_OBSERVATION",
            Self::StaleCutoffRegression { .. } => "ERR_MONITOR_F3_STALE_CUTOFF_REGRESSION",
            Self::ForkHalted => "ERR_MONITOR_F3_FORK_HALTED",
            Self::RetentionExhausted { .. } => "ERR_MONITOR_F3_RETENTION_EXHAUSTED",
            Self::UnknownAlert => "ERR_MONITOR_F3_UNKNOWN_ALERT",
            Self::AlreadyCleared => "ERR_MONITOR_F3_ALREADY_CLEARED",
            Self::UntrustedAck => "ERR_MONITOR_F3_UNTRUSTED_ACK",
            Self::InvalidClearance => "ERR_MONITOR_F3_INVALID_CLEARANCE",
            Self::NativeHashUnavailable => "ERR_MONITOR_F3_NATIVE_HASH_UNAVAILABLE",
            Self::Storage(error) => error.code(),
        }
    }
}

impl fmt::Display for MonitorF3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for MonitorF3Error {}

impl From<RecordError> for MonitorF3Error {
    fn from(value: RecordError) -> Self {
        Self::Codec(value)
    }
}

impl From<StorageFailure> for MonitorF3Error {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

/// Result of one key-use observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F3ObservationReport {
    /// Exact alert IDs created or reaffirmed.
    pub alerts: Vec<TypedId>,
    /// Whether every alert was already active from the same exact observation.
    pub replayed: bool,
}

/// Result of one clearance operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F3ClearanceReport {
    /// Cleared alert ID.
    pub alert: TypedId,
    /// Exact clearance object ID.
    pub clearance: TypedId,
    /// True when the same clearance was already durable.
    pub replayed: bool,
}

/// Result of latching fork evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct F3ForkReport {
    /// Exact fork evidence object ID.
    pub evidence: TypedId,
    /// True when the same fork evidence was already latched.
    pub replayed: bool,
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
) -> Result<Vec<u8>, MonitorF3Error> {
    let mut options = BoundedReadOptions::new(8192, Some(MAX_RECORD_BYTES));
    options.clamp_to_adapter_max = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(StorageFailure::NotFound.into())
        }
        Err(
            BoundedReadError::ZeroReadBound
            | BoundedReadError::SizeLimitExceeded { .. }
            | BoundedReadError::OffsetOverflow { .. }
            | BoundedReadError::ProtocolCountViolation { .. },
        ) => Err(malformed()),
        Err(BoundedReadError::Storage(error)) => Err(error.into()),
    }
}

/// Durable independent unexpected-key monitor.
#[derive(Debug)]
pub struct IndependentMonitorF3<S> {
    storage: S,
    paths: MonitorF3Paths,
    pin: MonitorF3Pin,
    active: ProfileSet,
    state_head: Option<PublishReceipt>,
    pending_state: Option<PendingState>,
    stale_cutoff_ms: u64,
    fork: Option<ForkState>,
    entries: Vec<AlertEntry>,
}

impl<S: StorageFs> IndependentMonitorF3<S> {
    /// Bootstraps an empty durable monitor state.
    pub fn bootstrap(
        mut storage: S,
        paths: MonitorF3Paths,
        pin: MonitorF3Pin,
        active: &ProfileSet,
    ) -> Result<Self, MonitorF3Error> {
        pin.validate(active)?;
        let state = DurableState {
            pin: pin.clone(),
            stale_cutoff_ms: 0,
            fork: None,
            entries: Vec::new(),
        };
        let bytes = state.encode()?;
        let receipt = storage.publish(paths.state(), &bytes, PublishMode::NoReplace)?;
        storage.sync_dir(&paths.state().parent())?;
        Ok(Self {
            storage,
            paths,
            pin,
            active: active.clone(),
            state_head: Some(receipt),
            pending_state: None,
            stale_cutoff_ms: 0,
            fork: None,
            entries: Vec::new(),
        })
    }

    /// Opens and validates durable state plus every referenced exact object.
    pub fn open<D: NativeDigest + ?Sized>(
        mut storage: S,
        paths: MonitorF3Paths,
        pin: MonitorF3Pin,
        active: &ProfileSet,
        digester: &D,
    ) -> Result<Self, MonitorF3Error> {
        pin.validate(active)?;
        let metadata = storage.stat(paths.state())?;
        let bytes = read_object(&mut storage, paths.state())?;
        let after_read = storage.stat(paths.state())?;
        if after_read.generation != metadata.generation || after_read.fence != metadata.fence {
            return Err(MonitorF3Error::Conflict("stateGeneration"));
        }
        let state = DurableState::decode(&bytes, active)?;
        if !same_pin(&state.pin, &pin) {
            return Err(MonitorF3Error::Conflict("pin"));
        }
        let mut monitor = Self {
            storage,
            paths,
            pin,
            active: active.clone(),
            state_head: Some(PublishReceipt {
                generation: metadata.generation,
                fence: metadata.fence,
            }),
            pending_state: None,
            stale_cutoff_ms: state.stale_cutoff_ms,
            fork: state.fork.clone(),
            entries: state.entries,
        };
        for entry in monitor.entries.clone() {
            let alert = monitor.read_alert(&entry.alert, digester)?;
            if let Some(clearance) = entry.clearance {
                let bytes = monitor.read_exact_object(
                    &monitor.paths.clearance(&clearance)?,
                    &clearance,
                    digester,
                    "clearance",
                )?;
                if entry.status == F3AlertStatus::ClearedByAck {
                    validate_retained_ack(&monitor.pin, &entry.alert, &alert, &bytes)?;
                }
            }
        }
        if let Some(fork) = &monitor.fork.clone() {
            monitor.read_exact_object(
                &monitor.paths.fork(&fork.evidence)?,
                &fork.evidence,
                digester,
                "forkEvidence",
            )?;
        }
        monitor.storage.sync_dir(&monitor.paths.state().parent())?;
        Ok(monitor)
    }

    /// Borrows storage mutably for deterministic fault injection.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the monitor and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }

    /// Current independent stale cutoff.
    pub const fn stale_cutoff_ms(&self) -> u64 {
        self.stale_cutoff_ms
    }

    /// Whether fork halt is latched.
    pub const fn fork_halted(&self) -> bool {
        self.fork.is_some()
    }

    /// Current active alert IDs in canonical order.
    pub fn active_alerts(&self) -> Vec<TypedId> {
        self.entries
            .iter()
            .filter(|entry| entry.status == F3AlertStatus::Active)
            .map(|entry| entry.alert.clone())
            .collect()
    }

    /// Current status of one alert, when retained.
    pub fn alert_status(&self, alert: &TypedId) -> Option<F3AlertStatus> {
        self.entries
            .iter()
            .find(|entry| entry.alert == *alert)
            .map(|entry| entry.status)
    }

    /// Reads and validates one retained exact alert preimage.
    pub fn alert_preimage<D: NativeDigest + ?Sized>(
        &mut self,
        alert: &TypedId,
        digester: &D,
    ) -> Result<F3Alert, MonitorF3Error> {
        self.read_alert(alert, digester)
    }

    /// Observes exact signed evidence and durably creates unexpected-key alerts.
    pub fn observe_key_use<D: NativeDigest + ?Sized>(
        &mut self,
        input: &KeyUseObservation,
        digester: &D,
    ) -> Result<F3ObservationReport, MonitorF3Error> {
        if self.fork.is_some() {
            return Err(MonitorF3Error::ForkHalted);
        }
        self.validate_observation(input)?;
        if input.observed_hi_ms < self.stale_cutoff_ms {
            return Err(MonitorF3Error::StaleObservation {
                observed_hi_ms: input.observed_hi_ms,
                cutoff_ms: self.stale_cutoff_ms,
            });
        }
        if input.subject.alg != self.pin.native_hash {
            return Err(MonitorF3Error::Malformed("subjectHash"));
        }
        let actual_subject = native_id(digester, self.pin.native_hash, &input.evidence)?;
        if actual_subject != input.subject {
            return Err(MonitorF3Error::Malformed("subject"));
        }
        let expected_id = self.expected_set_id(input, digester)?;
        let mut alerts = Vec::new();
        let mut candidates: Vec<(TypedId, F3Alert, Vec<u8>)> = Vec::new();
        let mut replayed = true;
        for key in &input.verified_keys {
            if input.expected_keys.contains(&key.key_id) {
                continue;
            }
            let alert = F3Alert {
                domain: self.pin.domain,
                account: input.account,
                operator: self.pin.operator,
                roster_epoch: self.pin.roster_epoch,
                subject: input.subject.clone(),
                unexpected_key: key.key_id,
                algorithm: key.algorithm.clone(),
                expected_keys: expected_id.clone(),
                evidence: input.evidence.clone(),
            };
            let bytes = alert.encode()?;
            let id = native_id(digester, self.pin.native_hash, &bytes)?;
            if !alerts.contains(&id) {
                alerts.push(id.clone());
            }
            if self.entry(&id).is_none() {
                replayed = false;
                candidates.push((id, alert, bytes));
            }
        }
        if alerts.is_empty() {
            return Ok(F3ObservationReport {
                alerts,
                replayed: true,
            });
        }

        let mut next_entries = self.entries.clone();
        for (id, _, _) in &candidates {
            if next_entries.iter().any(|entry| entry.alert == *id) {
                return Err(MonitorF3Error::Conflict("duplicateAlert"));
            }
            next_entries.push(AlertEntry {
                alert: id.clone(),
                status: F3AlertStatus::Active,
                clearance: None,
            });
        }
        next_entries.sort_by(|left, right| left.alert.cmp(&right.alert));
        self.check_candidate(&next_entries, self.stale_cutoff_ms, self.fork.clone())?;
        if !candidates.is_empty() {
            self.check_clearance_capacity(&next_entries, self.stale_cutoff_ms, self.fork.clone())?;
        }
        for (_, _, bytes) in &candidates {
            let id = native_id(digester, self.pin.native_hash, bytes)?;
            self.create_exact(&self.paths.alert(&id)?, bytes, &id, digester)?;
        }
        let candidate = DurableState {
            pin: self.pin.clone(),
            stale_cutoff_ms: self.stale_cutoff_ms,
            fork: self.fork.clone(),
            entries: next_entries,
        };
        self.publish_candidate(candidate)?;
        Ok(F3ObservationReport { alerts, replayed })
    }

    /// Clears one active alert with an exact independently trusted signed acknowledgement.
    pub fn acknowledge_alert<D, V>(
        &mut self,
        signed_ack_bytes: &[u8],
        verifier: &V,
        digester: &D,
    ) -> Result<F3ClearanceReport, MonitorF3Error>
    where
        D: NativeDigest + ?Sized,
        V: F3SignatureVerifier + ?Sized,
    {
        if signed_ack_bytes.is_empty() || signed_ack_bytes.len() > MAX_F3_CLEARANCE_BYTES {
            return Err(MonitorF3Error::InvalidClearance);
        }
        let signed = F3Ack::decode_signed(signed_ack_bytes)?;
        if signed.payload.domain != self.pin.domain {
            return Err(MonitorF3Error::InvalidClearance);
        }
        if !self
            .pin
            .trusted_ack_headers
            .iter()
            .any(|header| same_header(header, &signed.payload.header))
        {
            return Err(MonitorF3Error::UntrustedAck);
        }
        if signed.payload_bytes != signed.payload.encode()? {
            return Err(MonitorF3Error::InvalidClearance);
        }
        if !verifier.verify_f3_signature(
            &signed.payload_bytes,
            &signed.algorithm,
            &signed.signature,
        ) {
            return Err(MonitorF3Error::InvalidClearance);
        }
        let index = self
            .entries
            .iter()
            .position(|entry| entry.alert == signed.payload.alert)
            .ok_or(MonitorF3Error::UnknownAlert)?;
        let alert_id = self
            .entries
            .get(index)
            .ok_or(MonitorF3Error::UnknownAlert)?
            .alert
            .clone();
        let alert = self.read_alert(&alert_id, digester)?;
        if alert.unexpected_key != signed.payload.unexpected_key {
            return Err(MonitorF3Error::InvalidClearance);
        }
        self.clear_with_bytes(
            index,
            signed_ack_bytes,
            F3AlertStatus::ClearedByAck,
            digester,
        )
    }

    /// Clears one active alert with exact verifier-authenticated recovery evidence.
    pub fn clear_alert_by_recovery<D, V>(
        &mut self,
        alert: &TypedId,
        recovery_evidence: &[u8],
        verifier: &V,
        digester: &D,
    ) -> Result<F3ClearanceReport, MonitorF3Error>
    where
        D: NativeDigest + ?Sized,
        V: F3RecoveryVerifier + ?Sized,
    {
        if recovery_evidence.is_empty() || recovery_evidence.len() > MAX_F3_CLEARANCE_BYTES {
            return Err(MonitorF3Error::InvalidClearance);
        }
        let index = self
            .entries
            .iter()
            .position(|entry| entry.alert == *alert)
            .ok_or(MonitorF3Error::UnknownAlert)?;
        let preimage = self.read_alert(alert, digester)?;
        let preimage_bytes = preimage.encode()?;
        if !verifier.verify_f3_recovery(&preimage_bytes, recovery_evidence) {
            return Err(MonitorF3Error::InvalidClearance);
        }
        self.clear_with_bytes(
            index,
            recovery_evidence,
            F3AlertStatus::ClearedByRecovery,
            digester,
        )
    }

    /// Advances the independent stale cutoff without touching alert or fork state.
    pub fn advance_stale_cutoff(&mut self, cutoff_ms: u64) -> Result<(), MonitorF3Error> {
        if cutoff_ms < self.stale_cutoff_ms {
            return Err(MonitorF3Error::StaleCutoffRegression {
                current_ms: self.stale_cutoff_ms,
                candidate_ms: cutoff_ms,
            });
        }
        if cutoff_ms == self.stale_cutoff_ms {
            return Ok(());
        }
        self.check_candidate(&self.entries, cutoff_ms, self.fork.clone())?;
        let candidate = DurableState {
            pin: self.pin.clone(),
            stale_cutoff_ms: cutoff_ms,
            fork: self.fork.clone(),
            entries: self.entries.clone(),
        };
        self.publish_candidate(candidate)
    }

    /// Validates exact fork evidence and latches the first fork halt.
    pub fn record_fork_halt<D: NativeDigest + ?Sized>(
        &mut self,
        evidence_bytes: &[u8],
        resolve: &mut dyn FnMut(&[u8]) -> NestedLookup,
        digester: &D,
    ) -> Result<F3ForkReport, MonitorF3Error> {
        if evidence_bytes.is_empty() || evidence_bytes.len() > MAX_F3_EVIDENCE_BYTES {
            return Err(MonitorF3Error::Malformed("forkEvidence"));
        }
        let evidence = ForkEvidence::decode(evidence_bytes)?;
        if evidence.encode()? != evidence_bytes {
            return Err(MonitorF3Error::Malformed("forkEvidence"));
        }
        evidence.admit(&self.active)?;
        if evidence.domain != self.pin.domain {
            return Err(MonitorF3Error::Malformed("forkDomain"));
        }
        let mut left = None;
        let mut right = None;
        let mut capturing = |item: &[u8]| {
            let found = resolve(item);
            if item == evidence.left.as_slice() {
                left = Some(found.clone());
            }
            if item == evidence.right.as_slice() {
                right = Some(found.clone());
            }
            found
        };
        evidence.check_nested(&mut capturing)?;
        let (Some(NestedLookup::Head(left_head)), Some(NestedLookup::Head(right_head))) =
            (left, right)
        else {
            return Err(MonitorF3Error::Incomplete("forkEvidence"));
        };
        if left_head.root.is_empty()
            || right_head.root.is_empty()
            || left_head.root.len() > MAX_FORK_ROOT_BYTES
            || right_head.root.len() > MAX_FORK_ROOT_BYTES
        {
            return Err(MonitorF3Error::Malformed("forkRoot"));
        }
        let id = native_id(digester, self.pin.native_hash, evidence_bytes)?;
        if let Some(existing) = &self.fork {
            if existing.evidence == id {
                return Ok(F3ForkReport {
                    evidence: id,
                    replayed: true,
                });
            }
            return Err(MonitorF3Error::ForkHalted);
        }
        let fork = ForkState {
            evidence: id.clone(),
            origin: evidence.origin.clone(),
            size: left_head.size,
            left_root: left_head.root,
            right_root: right_head.root,
        };
        self.check_candidate(&self.entries, self.stale_cutoff_ms, Some(fork.clone()))?;
        self.create_exact(&self.paths.fork(&id)?, evidence_bytes, &id, digester)?;
        let candidate = DurableState {
            pin: self.pin.clone(),
            stale_cutoff_ms: self.stale_cutoff_ms,
            fork: Some(fork),
            entries: self.entries.clone(),
        };
        self.publish_candidate(candidate)?;
        Ok(F3ForkReport {
            evidence: id,
            replayed: false,
        })
    }

    fn entry(&self, alert: &TypedId) -> Option<&AlertEntry> {
        self.entries.iter().find(|entry| entry.alert == *alert)
    }

    fn validate_observation(&self, input: &KeyUseObservation) -> Result<(), MonitorF3Error> {
        if input.evidence.is_empty() || input.evidence.len() > MAX_F3_EVIDENCE_BYTES {
            return Err(MonitorF3Error::Malformed("evidence"));
        }
        if input.verified_keys.is_empty() || input.verified_keys.len() > MAX_KEY_USES {
            return Err(MonitorF3Error::Malformed("verifiedKeys"));
        }
        if input.expected_keys.is_empty() || input.expected_keys.len() > MAX_EXPECTED_KEYS {
            return Err(MonitorF3Error::Malformed("expectedKeys"));
        }
        if input
            .verified_keys
            .windows(2)
            .any(|pair| pair.first() >= pair.last())
            || input
                .expected_keys
                .windows(2)
                .any(|pair| pair.first() >= pair.last())
        {
            return Err(MonitorF3Error::Malformed("keyOrder"));
        }
        if input
            .verified_keys
            .iter()
            .any(|key| key.algorithm.is_empty() || key.algorithm.len() > 128)
        {
            return Err(MonitorF3Error::Malformed("keyAlgorithm"));
        }
        Ok(())
    }

    fn expected_set_id<D: NativeDigest + ?Sized>(
        &self,
        input: &KeyUseObservation,
        digester: &D,
    ) -> Result<TypedId, MonitorF3Error> {
        let mut canonical = Vec::new();
        put_n(&mut canonical, input.expected_keys.len())?;
        for key in &input.expected_keys {
            put_b(&mut canonical, key)?;
        }
        native_id(digester, self.pin.native_hash, &canonical)
    }

    fn check_candidate(
        &self,
        entries: &[AlertEntry],
        stale_cutoff_ms: u64,
        fork: Option<ForkState>,
    ) -> Result<(), MonitorF3Error> {
        if entries.len() > MAX_F3_ALERTS {
            return Err(MonitorF3Error::RetentionExhausted {
                count: entries.len(),
            });
        }
        let candidate = DurableState {
            pin: self.pin.clone(),
            stale_cutoff_ms,
            fork,
            entries: entries.to_vec(),
        };
        let bytes = candidate.encode()?;
        if bytes.len() > self.storage.max_object_bytes() {
            return Err(MonitorF3Error::RetentionExhausted {
                count: entries.len(),
            });
        }
        Ok(())
    }

    fn check_clearance_capacity(
        &self,
        entries: &[AlertEntry],
        stale_cutoff_ms: u64,
        fork: Option<ForkState>,
    ) -> Result<(), MonitorF3Error> {
        let fork = fork.or_else(|| Some(reserved_fork(&self.pin)));
        let clearance = TypedId {
            alg: self.pin.native_hash,
            digest: vec![0; self.pin.native_hash.width()],
        };
        let reserved = entries
            .iter()
            .map(|entry| {
                let mut entry = entry.clone();
                if entry.status == F3AlertStatus::Active {
                    entry.clearance = Some(clearance.clone());
                }
                entry
            })
            .collect();
        let candidate = DurableState {
            pin: self.pin.clone(),
            stale_cutoff_ms,
            fork,
            entries: reserved,
        };
        let bytes = candidate.encode()?;
        if bytes.len() > self.storage.max_object_bytes() {
            return Err(MonitorF3Error::RetentionExhausted {
                count: entries.len(),
            });
        }
        Ok(())
    }

    fn commit_state(&mut self, state: DurableState) {
        self.stale_cutoff_ms = state.stale_cutoff_ms;
        self.fork = state.fork;
        self.entries = state.entries;
    }

    fn finish_pending_state(&mut self) -> Result<(), MonitorF3Error> {
        let Some(pending) = self.pending_state.clone() else {
            return Ok(());
        };
        let metadata = self.storage.stat(self.paths.state())?;
        if metadata.generation != pending.receipt.generation
            || metadata.fence != pending.receipt.fence
        {
            return Err(MonitorF3Error::Conflict("pendingState"));
        }
        let stored = read_object(&mut self.storage, self.paths.state())?;
        if stored != pending.candidate.encode()? {
            return Err(MonitorF3Error::Conflict("pendingState"));
        }
        self.storage.sync_dir(&self.paths.state().parent())?;
        self.state_head = Some(pending.receipt);
        self.commit_state(pending.candidate);
        self.pending_state = None;
        Ok(())
    }

    fn publish_candidate(&mut self, candidate: DurableState) -> Result<(), MonitorF3Error> {
        if let Some(pending) = &self.pending_state {
            if pending.candidate != candidate {
                return Err(MonitorF3Error::Conflict("pendingState"));
            }
        }
        if self.pending_state.is_some() {
            return self.finish_pending_state();
        }

        let bytes = candidate.encode()?;
        let mode = match self.state_head {
            Some(head) => PublishMode::ReplaceExpected {
                generation: head.generation,
                fence: head.fence,
            },
            None => PublishMode::NoReplace,
        };
        let receipt = self.storage.publish(self.paths.state(), &bytes, mode)?;
        self.pending_state = Some(PendingState { receipt, candidate });
        self.finish_pending_state()
    }

    fn create_exact<D: NativeDigest + ?Sized>(
        &mut self,
        path: &StoragePath,
        bytes: &[u8],
        id: &TypedId,
        digester: &D,
    ) -> Result<(), MonitorF3Error> {
        match self.storage.create_exclusive(path, bytes) {
            Ok(()) => {
                self.storage.sync_dir(&path.parent())?;
                Ok(())
            }
            Err(StorageFailure::AlreadyExists) => {
                self.read_exact_object(path, id, digester, "object")?;
                let existing = read_object(&mut self.storage, path)?;
                if existing == bytes {
                    self.storage.sync_dir(&path.parent())?;
                    Ok(())
                } else {
                    Err(MonitorF3Error::Conflict("object"))
                }
            }
            Err(error) => Err(error.into()),
        }
    }

    fn read_exact_object<D: NativeDigest + ?Sized>(
        &mut self,
        path: &StoragePath,
        expected: &TypedId,
        digester: &D,
        field: &'static str,
    ) -> Result<Vec<u8>, MonitorF3Error> {
        let bytes = match read_object(&mut self.storage, path) {
            Ok(bytes) => bytes,
            Err(MonitorF3Error::Storage(StorageFailure::NotFound)) => {
                return Err(MonitorF3Error::Incomplete(field));
            }
            Err(error) => return Err(error),
        };
        if native_id(digester, self.pin.native_hash, &bytes)? != *expected {
            return Err(MonitorF3Error::Conflict(field));
        }
        Ok(bytes)
    }

    fn read_alert<D: NativeDigest + ?Sized>(
        &mut self,
        id: &TypedId,
        digester: &D,
    ) -> Result<F3Alert, MonitorF3Error> {
        let path = self.paths.alert(id)?;
        let bytes = self.read_exact_object(&path, id, digester, "alert")?;
        let alert = F3Alert::decode(&bytes)?;
        if alert.encode()? != bytes
            || alert.domain != self.pin.domain
            || alert.operator != self.pin.operator
            || alert.roster_epoch != self.pin.roster_epoch
            || alert.subject.alg != self.pin.native_hash
            || alert.expected_keys.alg != self.pin.native_hash
        {
            return Err(MonitorF3Error::Conflict("alert"));
        }
        let subject = native_id(digester, self.pin.native_hash, &alert.evidence)?;
        if subject != alert.subject {
            return Err(MonitorF3Error::Conflict("alertSubject"));
        }
        Ok(alert)
    }

    fn clear_with_bytes<D: NativeDigest + ?Sized>(
        &mut self,
        index: usize,
        clearance_bytes: &[u8],
        status: F3AlertStatus,
        digester: &D,
    ) -> Result<F3ClearanceReport, MonitorF3Error> {
        let clearance = native_id(digester, self.pin.native_hash, clearance_bytes)?;
        let Some(entry) = self.entries.get(index).cloned() else {
            return Err(MonitorF3Error::UnknownAlert);
        };
        if entry.status != F3AlertStatus::Active {
            if entry.clearance.as_ref() == Some(&clearance) {
                return Ok(F3ClearanceReport {
                    alert: entry.alert,
                    clearance,
                    replayed: true,
                });
            }
            return Err(MonitorF3Error::AlreadyCleared);
        }
        let mut next_entries = self.entries.clone();
        if let Some(next) = next_entries.get_mut(index) {
            next.status = status;
            next.clearance = Some(clearance.clone());
        } else {
            return Err(MonitorF3Error::UnknownAlert);
        }
        self.check_candidate(&next_entries, self.stale_cutoff_ms, self.fork.clone())?;
        self.create_exact(
            &self.paths.clearance(&clearance)?,
            clearance_bytes,
            &clearance,
            digester,
        )?;
        let candidate = DurableState {
            pin: self.pin.clone(),
            stale_cutoff_ms: self.stale_cutoff_ms,
            fork: self.fork.clone(),
            entries: next_entries,
        };
        self.publish_candidate(candidate)?;
        Ok(F3ClearanceReport {
            alert: entry.alert,
            clearance,
            replayed: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_wire_test_support::rec_codec as e;

    fn header(fill: u8) -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![[fill; 48]],
            profile_offset: F3_ACK_CONTEXT.len() + 4,
        }
    }

    #[derive(Debug)]
    struct MemoryFile {
        bytes: Vec<u8>,
        generation: u64,
        fence: pqvcs_server_foundation::storage::FenceToken,
    }

    #[derive(Debug, Default)]
    struct MemoryStorage {
        files: std::collections::BTreeMap<StoragePath, MemoryFile>,
        sync_failures: usize,
    }

    impl StorageFs for MemoryStorage {
        fn read_at(
            &mut self,
            path: &StoragePath,
            offset: u64,
            buf: &mut [u8],
        ) -> Result<usize, StorageFailure> {
            let Some(file) = self.files.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            let start = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
            if start > file.bytes.len() {
                return Err(StorageFailure::OutOfRange);
            }
            let count = file.bytes.len().saturating_sub(start).min(buf.len());
            let end = start.checked_add(count).ok_or(StorageFailure::OutOfRange)?;
            buf[..count].copy_from_slice(&file.bytes[start..end]);
            Ok(count)
        }

        fn stat(
            &mut self,
            path: &StoragePath,
        ) -> Result<pqvcs_server_foundation::storage::StorageObjectMetadata, StorageFailure>
        {
            let Some(file) = self.files.get(path) else {
                return Err(StorageFailure::NotFound);
            };
            Ok(pqvcs_server_foundation::storage::StorageObjectMetadata {
                generation: file.generation,
                fence: file.fence,
            })
        }

        fn create_exclusive(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
        ) -> Result<(), StorageFailure> {
            if self.files.contains_key(path) {
                return Err(StorageFailure::AlreadyExists);
            }
            self.files.insert(
                path.clone(),
                MemoryFile {
                    bytes: bytes.to_vec(),
                    generation: 0,
                    fence: pqvcs_server_foundation::storage::FenceToken::new(0),
                },
            );
            Ok(())
        }

        fn publish(
            &mut self,
            path: &StoragePath,
            bytes: &[u8],
            mode: PublishMode,
        ) -> Result<PublishReceipt, StorageFailure> {
            match mode {
                PublishMode::NoReplace => {
                    if self.files.contains_key(path) {
                        return Err(StorageFailure::AlreadyExists);
                    }
                    let receipt = PublishReceipt {
                        generation: 0,
                        fence: pqvcs_server_foundation::storage::FenceToken::new(0),
                    };
                    self.files.insert(
                        path.clone(),
                        MemoryFile {
                            bytes: bytes.to_vec(),
                            generation: receipt.generation,
                            fence: receipt.fence,
                        },
                    );
                    Ok(receipt)
                }
                PublishMode::ReplaceExpected { generation, fence } => {
                    let Some(file) = self.files.get(path) else {
                        return Err(StorageFailure::NotFound);
                    };
                    if file.generation != generation {
                        return Err(StorageFailure::GenerationMismatch {
                            expected: generation,
                            actual: file.generation,
                        });
                    }
                    if file.fence != fence {
                        return Err(StorageFailure::FenceMismatch {
                            expected: fence.get(),
                            actual: file.fence.get(),
                        });
                    }
                    let receipt = PublishReceipt {
                        generation: generation.saturating_add(1),
                        fence: pqvcs_server_foundation::storage::FenceToken::new(
                            generation.saturating_add(1),
                        ),
                    };
                    self.files.insert(
                        path.clone(),
                        MemoryFile {
                            bytes: bytes.to_vec(),
                            generation: receipt.generation,
                            fence: receipt.fence,
                        },
                    );
                    Ok(receipt)
                }
            }
        }

        fn sync_dir(&mut self, _: &StoragePath) -> Result<(), StorageFailure> {
            if self.sync_failures > 0 {
                self.sync_failures = self.sync_failures.saturating_sub(1);
                return Err(StorageFailure::Cancelled);
            }
            Ok(())
        }
    }

    fn test_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match algorithm {
            b"sha384" => &aws_lc_rs::digest::SHA384,
            b"sha512" => &aws_lc_rs::digest::SHA512,
            _ => return None,
        };
        Some(
            aws_lc_rs::digest::digest(algorithm, bytes)
                .as_ref()
                .to_vec(),
        )
    }

    fn test_paths() -> MonitorF3Paths {
        let parse = |path: &str| StoragePath::parse(path.as_bytes()).expect("test path");
        MonitorF3Paths::new(
            parse("m4-unit/state.bin"),
            parse("m4-unit/alerts"),
            parse("m4-unit/clearances"),
            parse("m4-unit/forks"),
        )
        .expect("test paths")
    }

    fn test_pin() -> MonitorF3Pin {
        MonitorF3Pin {
            domain: [1; 16],
            operator: [2; 16],
            roster_epoch: 0,
            native_hash: HashAlg::Sha384,
            monitor_header: header(9),
            trusted_ack_headers: vec![header(8)],
        }
    }

    fn test_alert(pin: &MonitorF3Pin, fill: u8) -> F3Alert {
        let evidence = vec![fill; 64];
        F3Alert {
            domain: pin.domain,
            account: [3; 16],
            operator: pin.operator,
            roster_epoch: pin.roster_epoch,
            subject: native_id(&test_digest, pin.native_hash, &evidence).expect("subject id"),
            unexpected_key: [fill; 48],
            algorithm: b"ML-DSA-87".to_vec(),
            expected_keys: TypedId::sha384_filled(fill.wrapping_add(1)),
            evidence,
        }
    }

    #[test]
    fn reopen_rejects_retained_ack_that_names_a_different_alert() {
        let pin = test_pin();
        let paths = test_paths();
        let mut storage = MemoryStorage::default();
        let alert = test_alert(&pin, 0x42);
        let alert_bytes = alert.encode().expect("alert bytes");
        let alert_id = native_id(&test_digest, pin.native_hash, &alert_bytes).expect("alert id");
        storage
            .create_exclusive(&paths.alert(&alert_id).expect("alert path"), &alert_bytes)
            .expect("write alert");

        let other_alert = TypedId::sha384_filled(0x77);
        let ack = F3Ack {
            header: header(8),
            domain: pin.domain,
            alert: other_alert,
            unexpected_key: [0x43; 48],
        };
        let ack_bytes = ack.encode_signed(b"signature").expect("signed ack");
        let ack_id = native_id(&test_digest, pin.native_hash, &ack_bytes).expect("ack id");
        storage
            .create_exclusive(
                &paths.clearance(&ack_id).expect("clearance path"),
                &ack_bytes,
            )
            .expect("write acknowledgement");

        let state = DurableState {
            pin: pin.clone(),
            stale_cutoff_ms: 0,
            fork: None,
            entries: vec![AlertEntry {
                alert: alert_id,
                status: F3AlertStatus::ClearedByAck,
                clearance: Some(ack_id),
            }],
        };
        storage
            .publish(
                paths.state(),
                &state.encode().expect("state bytes"),
                PublishMode::NoReplace,
            )
            .expect("write state");

        assert!(matches!(
            IndependentMonitorF3::open(storage, paths, pin, &ProfileSet::all(), &test_digest,),
            Err(MonitorF3Error::Conflict("clearance"))
        ));
    }

    #[test]
    fn exact_pending_retry_rejects_same_receipt_with_different_state_bytes() {
        let pin = test_pin();
        let paths = test_paths();
        let mut monitor = IndependentMonitorF3::bootstrap(
            MemoryStorage::default(),
            paths.clone(),
            pin,
            &ProfileSet::all(),
        )
        .expect("bootstrap monitor");
        let initial_bytes = monitor
            .storage_mut()
            .files
            .get(paths.state())
            .expect("initial state")
            .bytes
            .clone();

        monitor.storage_mut().sync_failures = 1;
        assert!(matches!(
            monitor.advance_stale_cutoff(100),
            Err(MonitorF3Error::Storage(StorageFailure::Cancelled))
        ));
        assert_eq!(monitor.stale_cutoff_ms(), 0);
        let pending_bytes = monitor
            .storage_mut()
            .files
            .get(paths.state())
            .expect("pending state")
            .bytes
            .clone();
        assert_ne!(pending_bytes, initial_bytes);

        {
            let file = monitor
                .storage_mut()
                .files
                .get_mut(paths.state())
                .expect("state file");
            file.bytes = initial_bytes;
        }
        assert!(matches!(
            monitor.advance_stale_cutoff(100),
            Err(MonitorF3Error::Conflict("pendingState"))
        ));
        assert_eq!(monitor.stale_cutoff_ms(), 0);

        {
            let file = monitor
                .storage_mut()
                .files
                .get_mut(paths.state())
                .expect("state file");
            file.bytes = pending_bytes;
        }
        monitor
            .advance_stale_cutoff(100)
            .expect("exact retry with matching bytes completes the pending sync");
        assert_eq!(monitor.stale_cutoff_ms(), 100);
    }

    #[test]
    fn f3_ack_roundtrips_and_rejects_wrong_package_algorithm() {
        let ack = F3Ack {
            header: header(1),
            domain: [2; 16],
            alert: TypedId::sha384_filled(3),
            unexpected_key: [4; 48],
        };
        let signed = ack.encode_signed(b"signature").unwrap();
        let decoded = F3Ack::decode_signed(&signed).unwrap();
        assert_eq!(decoded.payload, ack);
        assert_eq!(decoded.signature, b"signature");

        let payload = ack.encode().unwrap();
        let mut mismatched = Vec::new();
        put_b(&mut mismatched, &payload).unwrap();
        put_b(&mut mismatched, b"other").unwrap();
        put_b(&mut mismatched, b"signature").unwrap();
        assert!(F3Ack::decode_signed(&mismatched).is_err());
    }

    #[test]
    fn f3_ack_profile_mutant_fails_at_exact_profile_byte() {
        let ack = F3Ack {
            header: header(1),
            domain: [2; 16],
            alert: TypedId::sha384_filled(3),
            unexpected_key: [4; 48],
        };
        let mut bytes = ack.encode().unwrap();
        let at = ack.header.profile_offset;
        assert_eq!(at, F3_ACK_CONTEXT.len() + 4);
        bytes[at] = b'X';
        let err = F3Ack::decode(&bytes).unwrap_err();
        assert_eq!(err.kind, RecordErrorKind::InvalidValue);
        assert_eq!(err.offset, at);
    }

    #[test]
    fn f3_alert_roundtrips_byte_for_byte() {
        let alert = F3Alert {
            domain: [1; 16],
            account: [2; 16],
            operator: [3; 16],
            roster_epoch: 4,
            subject: TypedId::sha384_filled(5),
            unexpected_key: [6; 48],
            algorithm: b"ML-DSA-87".to_vec(),
            expected_keys: TypedId::sha384_filled(7),
            evidence: b"signed evidence".to_vec(),
        };
        let bytes = alert.encode().unwrap();
        assert_eq!(F3Alert::decode(&bytes).unwrap(), alert);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            F3Alert::decode(&trailing).unwrap_err().kind,
            RecordErrorKind::TrailingBytes
        );
    }

    #[test]
    fn state_codec_rejects_monitor_self_ack_pin() {
        let pin = MonitorF3Pin {
            domain: [1; 16],
            operator: [2; 16],
            roster_epoch: 0,
            native_hash: HashAlg::Sha384,
            monitor_header: header(9),
            trusted_ack_headers: vec![header(9)],
        };
        assert!(matches!(
            pin.validate(&ProfileSet::all()),
            Err(MonitorF3Error::InvalidConfig("monitorKeyCannotAck"))
        ));
    }

    #[test]
    fn independent_encoder_is_not_confused_with_alert_bytes() {
        let alert = F3Alert {
            domain: [1; 16],
            account: [2; 16],
            operator: [3; 16],
            roster_epoch: 0,
            subject: TypedId::sha384_filled(4),
            unexpected_key: [5; 48],
            algorithm: b"ML-DSA-87".to_vec(),
            expected_keys: TypedId::sha384_filled(6),
            evidence: e::b(b"not the production encoder"),
        };
        assert!(alert.encode().unwrap().starts_with(ALERT_TAG));
    }
}

//! Independently operated witness rotation integration.
//!
//! This module is the hosted-service boundary between authenticated operator
//! transport and the sans-I/O witness rotation reducers in `pqvcs-server-core`.
//! It owns the canonical operator exchange artifacts, checks that operator
//! processes have distinct operational custody and failure domains, assembles
//! exactly one signed-note artifact from complete per-operator components, and
//! then delegates cryptographic, quorum, cut and durable-floor validation to
//! `WitnessQuorumPublisherV2`.
//!
//! No external tenant path is opened here. All inputs are scoped fixture or
//! service-local facts supplied by the caller; the module performs no ambient
//! network, clock, filesystem or database access.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use aws_lc_rs::digest::{digest, SHA384};
use pqvcs_hosted_net::{
    CancellationToken, Deadline, HostedRequest, HostedScope as WireScope, OperatorTransport,
    TransportError,
};
use pqvcs_server_core::error::StorageFailure;
use pqvcs_server_core::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_core::roster_transition::VerifiedRosterEpoch;
use pqvcs_server_core::signer_roster::Roster;
use pqvcs_server_core::storage::StoragePath;
use pqvcs_server_core::time::TimeIntervalMs;
use pqvcs_server_core::witness_quorum::{WitnessQuorumInput, WitnessQuorumVerifiers};
use pqvcs_server_core::witness_quorum_v2::{
    WitnessCutoverReport, WitnessQuorumFloor, WitnessQuorumPublisherV2, WitnessQuorumV2Error,
    WitnessQuorumV2Outcome, WitnessQuorumV2Paths, WitnessQuorumV2Pins,
};
use pqvcs_server_core::PublicationHead;

/// Canonical operator-challenge tag, including its terminal NUL.
pub const OPERATOR_CHALLENGE_TAG: &[u8] = b"pqvcs/hosted-witness-operator-challenge/v1\0";
/// Canonical operator-component tag, including its terminal NUL.
pub const OPERATOR_COMPONENT_TAG: &[u8] = b"pqvcs/hosted-witness-operator-component/v1\0";
/// Maximum bytes in one unsigned publication note.
pub const MAX_NOTE_TEXT_BYTES: usize = 16_384;
/// Maximum bytes in one signer label, signature or strict item.
pub const MAX_COMPONENT_BYTES: usize = 262_144;
/// Maximum strict items supplied by one operator.
pub const MAX_STRICT_ITEMS_PER_OPERATOR: usize = 64;
/// Maximum signatures supplied by one operator.
pub const MAX_SIGNATURES_PER_OPERATOR: usize = 16;
/// Maximum operators in one exchange batch.
pub const MAX_EXCHANGE_OPERATORS: usize = 64;
/// Maximum canonical challenge or component bytes.
pub const MAX_OPERATOR_MESSAGE_BYTES: usize = 1_048_576;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest(&SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn bad(field: &'static str) -> OperatorExchangeError {
    OperatorExchangeError::Malformed(field)
}

fn rb(reader: &mut Reader<'_>) -> Result<Vec<u8>, OperatorExchangeError> {
    Ok(reader.b().map_err(|_| bad("bytes"))?.bytes.to_vec())
}

fn pb(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), OperatorExchangeError> {
    put_b(out, bytes).map_err(|_| bad("bytes"))
}

fn pn(out: &mut Vec<u8>, count: usize) -> Result<(), OperatorExchangeError> {
    put_n(out, count).map_err(|_| bad("count"))
}

fn ru(reader: &mut Reader<'_>) -> Result<u64, OperatorExchangeError> {
    reader.u64().map_err(|_| bad("u64"))
}

fn finish(reader: &Reader<'_>, len: usize) -> Result<(), OperatorExchangeError> {
    if reader.pos() == len {
        Ok(())
    } else {
        Err(bad("trailing"))
    }
}

fn base64_encode(bytes: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let value = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(value >> 18) as usize & 63]);
        out.push(ALPHABET[(value >> 12) as usize & 63]);
        out.push(if chunk.len() > 1 {
            ALPHABET[(value >> 6) as usize & 63]
        } else {
            b'='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[value as usize & 63]
        } else {
            b'='
        });
    }
    out
}

/// Why operator exchange or hosted rotation integration was refused or failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorExchangeError {
    /// Configuration is incomplete or not independent.
    InvalidConfig(&'static str),
    /// Canonical bytes or typed input are malformed.
    Malformed(&'static str),
    /// Evidence names a different roster epoch or digest.
    MixedEpoch,
    /// A retry, replica or second response cannot count as another operator.
    DuplicateOperator([u8; 16]),
    /// An operator is absent from the verified roster or independent binding set.
    UnknownOperator([u8; 16]),
    /// One operator did not supply every required note-key component.
    IncompleteComponent {
        /// Operator with incomplete evidence.
        operator: [u8; 16],
    },
    /// Fewer than q distinct operators supplied complete components.
    QuorumInsufficient {
        /// Required distinct operators.
        required: u64,
        /// Seen distinct operators.
        seen: u64,
    },
    /// Service time is too uncertain to classify component freshness.
    UnknownTime,
    /// At least one operator component is stale.
    StaleTime,
    /// Operator evidence is internally inconsistent.
    ComponentConflict(&'static str),
    /// Durable component storage failed; retry requires reconciliation of exact bytes.
    Storage(StorageFailure),
    /// Transport failed while exchanging with one operator.
    Transport(TransportError),
    /// The underlying verified quorum publisher refused or failed.
    Publisher(WitnessQuorumV2Error),
}

impl OperatorExchangeError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "ERR_OPERATOR_CONFIG",
            Self::Malformed(_) => "ERR_OPERATOR_COMPONENT_MALFORMED",
            Self::MixedEpoch => "ERR_OPERATOR_MIXED_EPOCH",
            Self::DuplicateOperator(_) => "ERR_OPERATOR_DUPLICATE",
            Self::UnknownOperator(_) => "ERR_OPERATOR_UNKNOWN",
            Self::IncompleteComponent { .. } => "ERR_OPERATOR_COMPONENT_INCOMPLETE",
            Self::QuorumInsufficient { .. } => "ERR_OPERATOR_QUORUM_INSUFFICIENT",
            Self::UnknownTime => "ERR_OPERATOR_TIME_UNKNOWN",
            Self::StaleTime => "ERR_OPERATOR_TIME_STALE",
            Self::ComponentConflict(_) => "ERR_OPERATOR_COMPONENT_CONFLICT",
            Self::Storage(error) => error.code(),
            Self::Transport(error) => error.code(),
            Self::Publisher(error) => error.code(),
        }
    }
}

impl fmt::Display for OperatorExchangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}
impl std::error::Error for OperatorExchangeError {}

impl From<WitnessQuorumV2Error> for OperatorExchangeError {
    fn from(error: WitnessQuorumV2Error) -> Self {
        Self::Publisher(error)
    }
}

fn hex16(bytes: [u8; 16]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn child_path(base: &StoragePath, segment: &str) -> Result<StoragePath, OperatorExchangeError> {
    let mut bytes = base.as_bytes();
    if !bytes.is_empty() {
        bytes.push(b'/');
    }
    bytes.extend_from_slice(segment.as_bytes());
    StoragePath::parse(&bytes).map_err(|_| OperatorExchangeError::InvalidConfig("componentPaths"))
}

/// Immutable object namespace for exact independently returned operator components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessOperatorComponentPaths {
    components: StoragePath,
}

impl WitnessOperatorComponentPaths {
    /// Creates the component namespace. Callers must place it disjointly from
    /// publisher, hosted-receipt and reconciliation objects.
    pub fn new(components: StoragePath) -> Result<Self, OperatorExchangeError> {
        if components.is_root() {
            return Err(OperatorExchangeError::InvalidConfig("componentPaths"));
        }
        Ok(Self { components })
    }

    /// Immutable exact component path for one publication and operator.
    pub fn component_path(
        &self,
        epoch: u64,
        size: u64,
        operator: [u8; 16],
    ) -> Result<StoragePath, OperatorExchangeError> {
        let epoch_dir = child_path(&self.components, &epoch.to_string())?;
        let size_dir = child_path(&epoch_dir, &size.to_string())?;
        child_path(&size_dir, &hex16(operator))
    }

    /// Namespace root, used for reconciliation and adapter inspection.
    pub const fn components(&self) -> &StoragePath {
        &self.components
    }
}

fn read_exact_object<S: pqvcs_server_core::floor_custody::FloorStorageFs>(
    storage: &mut S,
    path: &StoragePath,
    expected: &[u8],
) -> Result<bool, OperatorExchangeError> {
    let mut bytes = vec![0u8; expected.len().saturating_add(1)];
    let read = match storage.read_at(path, 0, &mut bytes) {
        Ok(read) => read,
        Err(StorageFailure::NotFound) => return Ok(false),
        Err(error) => return Err(OperatorExchangeError::Storage(error)),
    };
    if read != expected.len() || bytes.get(..read) != Some(expected) {
        return Err(OperatorExchangeError::ComponentConflict("storedComponent"));
    }
    Ok(true)
}

fn put_immutable_component<S: pqvcs_server_core::floor_custody::FloorStorageFs>(
    storage: &mut S,
    path: &StoragePath,
    bytes: &[u8],
) -> Result<(), OperatorExchangeError> {
    match storage.create_exclusive(path, bytes) {
        Ok(()) | Err(StorageFailure::AlreadyExists) => {}
        Err(error) => return Err(OperatorExchangeError::Storage(error)),
    }
    if !read_exact_object(storage, path, bytes)? {
        return Err(OperatorExchangeError::Storage(StorageFailure::Corrupted));
    }
    storage
        .sync_dir(&path.parent())
        .map_err(OperatorExchangeError::Storage)
}

/// Independent operational facts bound to one roster operator ID.
///
/// Process identity, key custody and failure domain must each be distinct
/// across operators. This is a local qualification pin, not a claim about a
/// future external operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentOperatorBinding {
    /// Stable roster operator ID.
    pub operator: [u8; 16],
    /// Authenticated operator process or endpoint identity bytes.
    pub process_identity: Vec<u8>,
    /// Independent key-custody domain identifier.
    pub key_custody: [u8; 16],
    /// Independent failure-domain identifier.
    pub failure_domain: [u8; 16],
}

impl IndependentOperatorBinding {
    fn validate_shape(&self) -> Result<(), OperatorExchangeError> {
        if self.process_identity.is_empty()
            || self.process_identity.len() > 256
            || self.key_custody == [0; 16]
            || self.failure_domain == [0; 16]
        {
            return Err(OperatorExchangeError::InvalidConfig("binding"));
        }
        Ok(())
    }
}

/// Exact independent-operator binding set for one roster lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentOperatorBindings {
    operators: BTreeMap<[u8; 16], IndependentOperatorBinding>,
}

impl IndependentOperatorBindings {
    /// Builds a binding set after rejecting shared process, custody or failure domains.
    pub fn new(bindings: Vec<IndependentOperatorBinding>) -> Result<Self, OperatorExchangeError> {
        if bindings.is_empty() || bindings.len() > MAX_EXCHANGE_OPERATORS {
            return Err(OperatorExchangeError::InvalidConfig("operators"));
        }
        let mut operators = BTreeMap::new();
        let mut processes = BTreeSet::new();
        let mut custody = BTreeSet::new();
        let mut failures = BTreeSet::new();
        for binding in bindings {
            binding.validate_shape()?;
            if operators
                .insert(binding.operator, binding.clone())
                .is_some()
            {
                return Err(OperatorExchangeError::DuplicateOperator(binding.operator));
            }
            if !processes.insert(binding.process_identity.clone())
                || !custody.insert(binding.key_custody)
                || !failures.insert(binding.failure_domain)
            {
                return Err(OperatorExchangeError::InvalidConfig("independence"));
            }
        }
        Ok(Self { operators })
    }

    /// Validates that this set exactly covers the stable roster operator IDs.
    pub fn validate_roster(&self, roster: &Roster) -> Result<(), OperatorExchangeError> {
        let roster_ids: BTreeSet<[u8; 16]> = roster
            .operators
            .iter()
            .map(|operator| operator.id)
            .collect();
        let bound_ids: BTreeSet<[u8; 16]> = self.operators.keys().copied().collect();
        if roster_ids != bound_ids {
            return Err(OperatorExchangeError::InvalidConfig("rosterOperators"));
        }
        Ok(())
    }

    /// Returns whether an operator has an independent binding.
    pub fn contains(&self, operator: &[u8; 16]) -> bool {
        self.operators.contains_key(operator)
    }

    /// Returns one independent binding.
    pub fn get(&self, operator: &[u8; 16]) -> Option<&IndependentOperatorBinding> {
        self.operators.get(operator)
    }
}

/// One public signer-label/signature pair over the exact unsigned note text.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OperatorNoteSignature {
    /// Public signer label carried in the C2SP signed note.
    pub signer_label: Vec<u8>,
    /// Signature bytes produced by the independently held note key.
    pub signature: Vec<u8>,
}

impl OperatorNoteSignature {
    fn validate(&self) -> Result<(), OperatorExchangeError> {
        if self.signer_label.is_empty()
            || self.signer_label.len() > 128
            || std::str::from_utf8(&self.signer_label).is_err()
            || self
                .signer_label
                .iter()
                .any(|byte| byte.is_ascii_whitespace())
            || self.signature.is_empty()
            || self.signature.len() > MAX_COMPONENT_BYTES
        {
            return Err(OperatorExchangeError::Malformed("signature"));
        }
        Ok(())
    }

    fn encode(&self, out: &mut Vec<u8>) -> Result<(), OperatorExchangeError> {
        self.validate()?;
        pb(out, &self.signer_label)?;
        pb(out, &self.signature)?;
        Ok(())
    }

    fn decode(reader: &mut Reader<'_>) -> Result<Self, OperatorExchangeError> {
        let value = Self {
            signer_label: rb(reader)?,
            signature: rb(reader)?,
        };
        value.validate()?;
        Ok(value)
    }
}

/// Complete evidence returned by one independently operated witness process.
///
/// The component names the exact roster epoch and digest it answers for. It
/// carries no private key material. Strict items are detached complete
/// `B(payload)||B(sigAlg)||B(sig)` artifacts and are preserved byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorNoteComponent {
    /// Stable roster operator ID.
    pub operator: [u8; 16],
    /// Roster epoch answered by this component.
    pub roster_epoch: u64,
    /// SHA-384 digest of the exact roster bytes.
    pub roster_digest: [u8; 48],
    /// Checked interval at which the operator produced the component.
    pub observed: TimeIntervalMs,
    /// Complete signatures for every note key pinned to this operator.
    pub signatures: Vec<OperatorNoteSignature>,
    /// Detached strict-head evidence items produced by this operator.
    pub strict_items: Vec<Vec<u8>>,
}

impl OperatorNoteComponent {
    fn validate_shape(&self) -> Result<(), OperatorExchangeError> {
        if self.signatures.is_empty() || self.signatures.len() > MAX_SIGNATURES_PER_OPERATOR {
            return Err(OperatorExchangeError::IncompleteComponent {
                operator: self.operator,
            });
        }
        if self
            .signatures
            .windows(2)
            .any(|pair| pair.first() >= pair.get(1))
        {
            return Err(OperatorExchangeError::ComponentConflict("signatureOrder"));
        }
        for signature in &self.signatures {
            signature.validate()?;
        }
        if self.strict_items.len() > MAX_STRICT_ITEMS_PER_OPERATOR
            || self
                .strict_items
                .iter()
                .any(|item| item.is_empty() || item.len() > MAX_COMPONENT_BYTES)
        {
            return Err(OperatorExchangeError::Malformed("strictItems"));
        }
        Ok(())
    }

    /// Encodes the canonical component bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, OperatorExchangeError> {
        self.validate_shape()?;
        let mut out = Vec::from(OPERATOR_COMPONENT_TAG);
        pb(&mut out, &self.operator)?;
        put_u64(&mut out, self.roster_epoch);
        pb(&mut out, &self.roster_digest)?;
        put_u64(&mut out, self.observed.start_ms());
        put_u64(&mut out, self.observed.end_ms());
        pn(&mut out, self.signatures.len())?;
        for signature in &self.signatures {
            signature.encode(&mut out)?;
        }
        pn(&mut out, self.strict_items.len())?;
        for item in &self.strict_items {
            pb(&mut out, item)?;
        }
        if out.len() > MAX_OPERATOR_MESSAGE_BYTES {
            return Err(OperatorExchangeError::Malformed("componentBytes"));
        }
        Ok(out)
    }

    /// Strictly decodes one canonical component.
    pub fn decode_vec(bytes: &[u8]) -> Result<Self, OperatorExchangeError> {
        if bytes.len() > MAX_OPERATOR_MESSAGE_BYTES {
            return Err(OperatorExchangeError::Malformed("componentBytes"));
        }
        let mut reader = Reader::new(bytes);
        reader.tag(OPERATOR_COMPONENT_TAG).map_err(|_| bad("tag"))?;
        let operator: [u8; 16] = reader.d().map_err(|_| bad("operator"))?;
        let roster_epoch = ru(&mut reader)?;
        let roster_digest: [u8; 48] = reader.k().map_err(|_| bad("rosterDigest"))?;
        let observed_start = ru(&mut reader)?;
        let observed_end = ru(&mut reader)?;
        let observed = TimeIntervalMs::new(observed_start, observed_end)
            .map_err(|_| OperatorExchangeError::UnknownTime)?;
        let signature_count = usize::try_from(reader.n().map_err(|_| bad("signatures"))?)
            .map_err(|_| bad("signatures"))?;
        if signature_count > MAX_SIGNATURES_PER_OPERATOR {
            return Err(OperatorExchangeError::Malformed("signatures"));
        }
        let mut signatures = Vec::with_capacity(signature_count);
        for _ in 0..signature_count {
            signatures.push(OperatorNoteSignature::decode(&mut reader)?);
        }
        let strict_count = usize::try_from(reader.n().map_err(|_| bad("strictItems"))?)
            .map_err(|_| bad("strictItems"))?;
        if strict_count > MAX_STRICT_ITEMS_PER_OPERATOR {
            return Err(OperatorExchangeError::Malformed("strictItems"));
        }
        let mut strict_items = Vec::with_capacity(strict_count);
        for _ in 0..strict_count {
            strict_items.push(rb(&mut reader)?);
        }
        finish(&reader, bytes.len())?;
        let component = Self {
            operator,
            roster_epoch,
            roster_digest,
            observed,
            signatures,
            strict_items,
        };
        component.validate_shape()?;
        Ok(component)
    }
}

/// Canonical challenge sent to one independent operator endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorWitnessChallenge {
    /// Digest of the logical witness request being answered.
    pub request_digest: [u8; 48],
    /// Exact active roster epoch.
    pub roster_epoch: u64,
    /// SHA-384 digest of the exact active roster bytes.
    pub roster_digest: [u8; 48],
    /// Exact unsigned publication-note text.
    pub note_text: Vec<u8>,
    /// Number of required strict native heads.
    pub strict_head_count: u64,
    /// Checked service-time interval for this exchange.
    pub service_time: TimeIntervalMs,
}

impl OperatorWitnessChallenge {
    fn validate(&self) -> Result<(), OperatorExchangeError> {
        if self.note_text.is_empty()
            || self.note_text.len() > MAX_NOTE_TEXT_BYTES
            || !self.note_text.ends_with(b"\n")
        {
            return Err(OperatorExchangeError::Malformed("noteText"));
        }
        Ok(())
    }

    /// Encodes canonical challenge bytes.
    pub fn encode_vec(&self) -> Result<Vec<u8>, OperatorExchangeError> {
        self.validate()?;
        let mut out = Vec::from(OPERATOR_CHALLENGE_TAG);
        pb(&mut out, &self.request_digest)?;
        put_u64(&mut out, self.roster_epoch);
        pb(&mut out, &self.roster_digest)?;
        pb(&mut out, &self.note_text)?;
        put_u64(&mut out, self.strict_head_count);
        put_u64(&mut out, self.service_time.start_ms());
        put_u64(&mut out, self.service_time.end_ms());
        if out.len() > MAX_OPERATOR_MESSAGE_BYTES {
            return Err(OperatorExchangeError::Malformed("challengeBytes"));
        }
        Ok(out)
    }

    /// Strictly decodes canonical challenge bytes.
    pub fn decode_vec(bytes: &[u8]) -> Result<Self, OperatorExchangeError> {
        if bytes.len() > MAX_OPERATOR_MESSAGE_BYTES {
            return Err(OperatorExchangeError::Malformed("challengeBytes"));
        }
        let mut reader = Reader::new(bytes);
        reader.tag(OPERATOR_CHALLENGE_TAG).map_err(|_| bad("tag"))?;
        let request_digest: [u8; 48] = reader.k().map_err(|_| bad("requestDigest"))?;
        let roster_epoch = ru(&mut reader)?;
        let roster_digest: [u8; 48] = reader.k().map_err(|_| bad("rosterDigest"))?;
        let note_text = rb(&mut reader)?;
        let strict_head_count = ru(&mut reader)?;
        let start = ru(&mut reader)?;
        let end = ru(&mut reader)?;
        let service_time =
            TimeIntervalMs::new(start, end).map_err(|_| OperatorExchangeError::UnknownTime)?;
        finish(&reader, bytes.len())?;
        let challenge = Self {
            request_digest,
            roster_epoch,
            roster_digest,
            note_text,
            strict_head_count,
            service_time,
        };
        challenge.validate()?;
        Ok(challenge)
    }
}

/// Sends one canonical challenge over one authenticated operator transport and
/// strictly decodes the returned component.
///
/// Callers use a separately authenticated transport for each operator endpoint.
/// The transport is responsible for TLS 1.3, peer identity, challenge, nonce
/// and deadline enforcement. This helper additionally binds the application
/// component to the expected operator ID and exact logical challenge; it never
/// treats transport success alone as witness evidence.
pub fn exchange_operator_component<T: OperatorTransport + ?Sized>(
    transport: &T,
    expected_operator: [u8; 16],
    scope: WireScope,
    request_id: Vec<u8>,
    challenge: &OperatorWitnessChallenge,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<OperatorNoteComponent, OperatorExchangeError> {
    let payload = challenge.encode_vec()?;
    let request = HostedRequest {
        scope,
        operation: "witness-submit".to_owned(),
        request_id,
        expected_revision: 0,
        payload,
    };
    let response = transport
        .exchange_operator(request, deadline, cancel)
        .map_err(OperatorExchangeError::Transport)?;
    if response.outcome != "host-accepted" {
        return Err(OperatorExchangeError::Transport(TransportError::Rejected(
            response.outcome,
        )));
    }
    let component = OperatorNoteComponent::decode_vec(&response.result)?;
    if component.operator != expected_operator {
        return Err(OperatorExchangeError::ComponentConflict("operatorIdentity"));
    }
    if component.roster_epoch != challenge.roster_epoch
        || component.roster_digest != challenge.roster_digest
    {
        return Err(OperatorExchangeError::MixedEpoch);
    }
    Ok(component)
}

/// One independently authenticated operator endpoint participating in an exchange.
pub struct OperatorEndpoint<'a> {
    /// Transport already authenticated to exactly one operator endpoint.
    pub transport: &'a dyn OperatorTransport,
    /// Roster operator expected at that endpoint.
    pub operator: [u8; 16],
    /// Unique logical request ID for this endpoint exchange.
    pub request_id: Vec<u8>,
}

/// Collects canonical components from independently authenticated endpoints.
///
/// Endpoint order is irrelevant. The returned components are sorted by distinct
/// operator ID; a duplicate endpoint or duplicate response is refused rather
/// than counted twice. Collection is sequential and bounded by the caller's
/// single deadline so one operator cannot reset the budget for another.
pub fn collect_operator_components(
    endpoints: &[OperatorEndpoint<'_>],
    scope: WireScope,
    challenge: &OperatorWitnessChallenge,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Vec<OperatorNoteComponent>, OperatorExchangeError> {
    if endpoints.is_empty() || endpoints.len() > MAX_EXCHANGE_OPERATORS {
        return Err(OperatorExchangeError::Malformed("endpoints"));
    }
    let mut expected = BTreeSet::new();
    for endpoint in endpoints {
        if !expected.insert(endpoint.operator) {
            return Err(OperatorExchangeError::DuplicateOperator(endpoint.operator));
        }
    }
    let mut components = Vec::with_capacity(endpoints.len());
    for endpoint in endpoints {
        components.push(exchange_operator_component(
            endpoint.transport,
            endpoint.operator,
            scope.clone(),
            endpoint.request_id.clone(),
            challenge,
            deadline,
            cancel,
        )?);
    }
    components.sort_by_key(|component| component.operator);
    Ok(components)
}

/// Complete collected operator exchange for one publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorExchangeBatch {
    /// Exact unsigned note text signed by publisher and operators.
    pub note_text: Vec<u8>,
    /// Publisher signer label.
    pub publisher_signer: Vec<u8>,
    /// Publisher signature over `note_text`.
    pub publisher_signature: Vec<u8>,
    /// Complete components sorted by distinct operator ID.
    pub components: Vec<OperatorNoteComponent>,
    /// Checked service time used only to classify exchange freshness.
    pub service_time: TimeIntervalMs,
    /// Maximum affirmative component age.
    pub max_component_age_ms: u64,
}

impl OperatorExchangeBatch {
    /// Validates operator independence, epoch binding, completeness and freshness.
    pub fn validate(
        &self,
        verified: &VerifiedRosterEpoch,
        bindings: &IndependentOperatorBindings,
        strict_required: bool,
    ) -> Result<(), OperatorExchangeError> {
        if self.note_text.is_empty()
            || self.note_text.len() > MAX_NOTE_TEXT_BYTES
            || !self.note_text.ends_with(b"\n")
            || self.publisher_signer.is_empty()
            || self.publisher_signer.len() > 128
            || std::str::from_utf8(&self.publisher_signer).is_err()
            || self
                .publisher_signer
                .iter()
                .any(|byte| byte.is_ascii_whitespace())
            || self.publisher_signature.is_empty()
            || self.publisher_signature.len() > MAX_COMPONENT_BYTES
            || self.max_component_age_ms == 0
        {
            return Err(OperatorExchangeError::Malformed("batch"));
        }
        bindings.validate_roster(verified.roster())?;
        if self.components.is_empty() || self.components.len() > MAX_EXCHANGE_OPERATORS {
            return Err(OperatorExchangeError::Malformed("components"));
        }
        for pair in self.components.windows(2) {
            let (left, right) = (&pair[0], &pair[1]);
            if left.operator == right.operator {
                return Err(OperatorExchangeError::DuplicateOperator(left.operator));
            }
            if left.operator > right.operator {
                return Err(OperatorExchangeError::ComponentConflict("operatorOrder"));
            }
        }
        let roster = verified.roster();
        let mut signer_labels = BTreeSet::new();
        if !signer_labels.insert(self.publisher_signer.clone()) {
            return Err(OperatorExchangeError::ComponentConflict("publisherSigner"));
        }
        for component in &self.components {
            if component.roster_epoch != roster.epoch
                || component.roster_digest != verified.roster_digest()
            {
                return Err(OperatorExchangeError::MixedEpoch);
            }
            let Some(roster_operator) = roster
                .operators
                .iter()
                .find(|operator| operator.id == component.operator)
            else {
                return Err(OperatorExchangeError::UnknownOperator(component.operator));
            };
            if !bindings.contains(&component.operator) {
                return Err(OperatorExchangeError::UnknownOperator(component.operator));
            }
            if component.signatures.len() != roster_operator.note_keys.len() {
                return Err(OperatorExchangeError::IncompleteComponent {
                    operator: component.operator,
                });
            }
            if strict_required && component.strict_items.is_empty() {
                return Err(OperatorExchangeError::IncompleteComponent {
                    operator: component.operator,
                });
            }
            for signature in &component.signatures {
                if !signer_labels.insert(signature.signer_label.clone()) {
                    return Err(OperatorExchangeError::ComponentConflict("signerLabel"));
                }
            }
            let Some(max_age) = self
                .service_time
                .end_ms()
                .checked_sub(component.observed.start_ms())
            else {
                return Err(OperatorExchangeError::UnknownTime);
            };
            let min_age = self
                .service_time
                .start_ms()
                .saturating_sub(component.observed.end_ms());
            if max_age > self.max_component_age_ms {
                if min_age > self.max_component_age_ms {
                    return Err(OperatorExchangeError::StaleTime);
                }
                return Err(OperatorExchangeError::UnknownTime);
            }
        }
        let seen = u64::try_from(self.components.len()).unwrap_or(u64::MAX);
        if seen < roster.q {
            return Err(OperatorExchangeError::QuorumInsufficient {
                required: roster.q,
                seen,
            });
        }
        Ok(())
    }

    /// Assembles the exact C2SP signed-note bytes from validated components.
    pub fn assemble_signed_note(&self) -> Vec<u8> {
        let mut out = self.note_text.clone();
        out.extend_from_slice(b"\n");
        out.extend_from_slice("— ".as_bytes());
        out.extend_from_slice(&self.publisher_signer);
        out.extend_from_slice(b" ");
        out.extend_from_slice(&base64_encode(&self.publisher_signature));
        out.extend_from_slice(b"\n");
        for component in &self.components {
            for signature in &component.signatures {
                out.extend_from_slice("— ".as_bytes());
                out.extend_from_slice(&signature.signer_label);
                out.extend_from_slice(b" ");
                out.extend_from_slice(&base64_encode(&signature.signature));
                out.extend_from_slice(b"\n");
            }
        }
        out
    }

    /// Returns all strict items in canonical byte order, removing exact duplicates.
    pub fn assembled_strict_items(&self) -> Vec<Vec<u8>> {
        let mut items = BTreeSet::new();
        for component in &self.components {
            for item in &component.strict_items {
                items.insert(item.clone());
            }
        }
        items.into_iter().collect()
    }
}

/// Owned typed artifacts needed for one verified witness publication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WitnessPublicationArtifacts {
    /// Advertised publication pair head.
    pub head: PublicationHead,
    /// Exact anchor checkpoint payload bytes.
    pub anchor_payload: Vec<u8>,
    /// Exact dependent checkpoint payload bytes.
    pub dependent_payload: Vec<u8>,
    /// Independently collected operator exchange.
    pub exchange: OperatorExchangeBatch,
}

/// Hosted-service witness rotation coordinator.
///
/// The wrapper enforces independent operation at the service boundary and then
/// uses the verified sans-I/O publisher for every durable note, strict item,
/// obligation-relevant floor, cut and chain-link fact.
#[derive(Debug)]
pub struct WitnessRotationService<S> {
    publisher: WitnessQuorumPublisherV2<S>,
    bindings: IndependentOperatorBindings,
    component_paths: WitnessOperatorComponentPaths,
}

impl<S: pqvcs_server_core::floor_custody::FloorStorageFs> WitnessRotationService<S> {
    /// Constructs a service wrapper after checking static pins and independence.
    pub fn new(
        storage: S,
        paths: WitnessQuorumV2Paths,
        pins: WitnessQuorumV2Pins,
        bindings: IndependentOperatorBindings,
        component_paths: WitnessOperatorComponentPaths,
    ) -> Result<Self, OperatorExchangeError> {
        Ok(Self {
            publisher: WitnessQuorumPublisherV2::new(storage, paths, pins)?,
            bindings,
            component_paths,
        })
    }

    /// Mutably borrows storage for deterministic test fault control.
    pub fn storage_mut(&mut self) -> &mut S {
        self.publisher.storage_mut()
    }

    /// Consumes the service and returns storage.
    pub fn into_storage(self) -> S {
        self.publisher.into_storage()
    }

    /// Borrows the independent operator bindings.
    pub const fn bindings(&self) -> &IndependentOperatorBindings {
        &self.bindings
    }

    /// Immutable component object paths.
    pub const fn component_paths(&self) -> &WitnessOperatorComponentPaths {
        &self.component_paths
    }

    /// Reads the authoritative global floor.
    pub fn read_global_floor(
        &mut self,
    ) -> Result<Option<WitnessQuorumFloor>, OperatorExchangeError> {
        Ok(self.publisher.read_global_floor()?)
    }

    /// Initializes epoch zero only from an independently verified genesis roster.
    pub fn initialize_genesis(
        &mut self,
        verified: &VerifiedRosterEpoch,
    ) -> Result<(), OperatorExchangeError> {
        self.bindings.validate_roster(verified.roster())?;
        self.publisher.initialize_genesis(verified)?;
        Ok(())
    }

    /// Publishes or exactly recovers one quorum assembled from independent operators.
    pub fn publish_with_operators(
        &mut self,
        verified: &VerifiedRosterEpoch,
        artifacts: &WitnessPublicationArtifacts,
        verifiers: WitnessQuorumVerifiers<'_>,
    ) -> Result<WitnessQuorumV2Outcome, OperatorExchangeError> {
        self.bindings.validate_roster(verified.roster())?;
        let strict_required = verifiers_strict_required(verified);
        artifacts
            .exchange
            .validate(verified, &self.bindings, strict_required)?;
        let signed_note = artifacts.exchange.assemble_signed_note();
        let strict_items = artifacts.exchange.assembled_strict_items();
        let strict_refs: Vec<&[u8]> = strict_items.iter().map(Vec::as_slice).collect();
        for component in &artifacts.exchange.components {
            let bytes = component.encode_vec()?;
            let path = self.component_paths.component_path(
                verified.roster().epoch,
                artifacts.head.tree_size,
                component.operator,
            )?;
            put_immutable_component(self.publisher.storage_mut(), &path, &bytes)?;
        }
        let input = WitnessQuorumInput {
            head: &artifacts.head,
            anchor_payload: &artifacts.anchor_payload,
            dependent_payload: &artifacts.dependent_payload,
            signed_note: &signed_note,
            strict_items: &strict_refs,
        };
        let outcome = self
            .publisher
            .publish_signed_note(verified, input, verifiers)?;
        let operators = match &outcome {
            WitnessQuorumV2Outcome::Published(report) => &report.receipt.operators,
            WitnessQuorumV2Outcome::Duplicate(receipt) => &receipt.operators,
        };
        if operators
            .iter()
            .any(|operator| !self.bindings.contains(operator))
        {
            return Err(OperatorExchangeError::ComponentConflict("countedOperators"));
        }
        Ok(outcome)
    }

    /// Activates a verified successor epoch after checking independent operator coverage.
    ///
    /// A naked successor cannot satisfy the `VerifiedRosterEpoch` type. The
    /// underlying publisher additionally re-checks the exact signed package,
    /// predecessor floor, receipt bytes, CAS lineage, unresolved intents and
    /// copied final receipt before moving the global floor.
    pub fn activate_successor(
        &mut self,
        successor: &VerifiedRosterEpoch,
        package_bytes: &[u8],
        final_old_receipt: &[u8],
    ) -> Result<WitnessCutoverReport, OperatorExchangeError> {
        self.bindings.validate_roster(successor.roster())?;
        Ok(self
            .publisher
            .activate_successor(successor, package_bytes, final_old_receipt)?)
    }
}

fn verifiers_strict_required(verified: &VerifiedRosterEpoch) -> bool {
    verified
        .profiles()
        .contains(pqvcs_server_core::config::Profile::Strict)
}

/// Digest of one canonical operator component for audit correlation.
pub fn operator_component_digest(
    component: &OperatorNoteComponent,
) -> Result<[u8; 48], OperatorExchangeError> {
    Ok(sha384(&component.encode_vec()?))
}

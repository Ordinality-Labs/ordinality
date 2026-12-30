use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{digest, SHA384};
use zeroize::Zeroizing;

use crate::wire_codec::{bounded, put_bytes, put_scope, read_ascii, read_scope, Reader};
use crate::{
    CHUNK_TAG, DEFAULT_CHALLENGE_MS, ID_BYTES, MAX_CHUNK_BYTES, MAX_PAYLOAD_BYTES, REQUEST_TAG,
    RESPONSE_TAG,
};

pub(crate) const OPERATIONS: &[&str] = &[
    "amend",
    "archive",
    "cancel",
    "download",
    "enroll",
    "export",
    "policy-fetch",
    "policy-publish",
    "policy-sync",
    "purge",
    "restore",
    "revoke",
    "review",
    "status",
    "witness-status",
    "witness-submit",
];

/// A transport failure with a stable machine-readable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The socket failed.
    Io(String),
    /// The caller cancelled before completion.
    Cancelled,
    /// The explicit deadline elapsed.
    DeadlineExceeded,
    /// A frame exceeded the hard bound.
    FrameTooLarge,
    /// A frame was truncated or not canonical.
    MalformedFrame(&'static str),
    /// An unknown protocol tag or operation was received.
    UnknownFrame,
    /// The peer could not be authenticated.
    AuthenticationFailed,
    /// The peer authenticated but is not allowed for the scope.
    ScopeDenied,
    /// A challenge or nonce was expired or reused.
    StaleChallenge,
    /// A bounded transport table reached its capacity.
    CapacityExceeded,
    /// A request was sent to a redirect or alternate endpoint.
    RedirectDenied,
    /// The repository's pinned enrollment currently disables hosted transfers.
    SyncDisabled,
    /// The service refused the operation.
    Rejected(String),
}

impl TransportError {
    /// Stable code used in diagnostics and service logs.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Io(_) => "ERR_NET_IO",
            Self::Cancelled => "ERR_NET_CANCELLED",
            Self::DeadlineExceeded => "ERR_NET_DEADLINE",
            Self::FrameTooLarge => "ERR_NET_FRAME_TOO_LARGE",
            Self::MalformedFrame(_) => "ERR_NET_MALFORMED_FRAME",
            Self::UnknownFrame => "ERR_NET_UNKNOWN_FRAME",
            Self::AuthenticationFailed => "ERR_NET_AUTH",
            Self::ScopeDenied => "ERR_NET_SCOPE",
            Self::StaleChallenge => "ERR_NET_STALE_CHALLENGE",
            Self::CapacityExceeded => "ERR_NET_LIMIT",
            Self::RedirectDenied => "ERR_NET_REDIRECT",
            Self::SyncDisabled => "ERR_NET_SYNC_DISABLED",
            Self::Rejected(_) => "ERR_NET_REJECTED",
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) | Self::Rejected(message) => write!(f, "{}: {message}", self.code()),
            Self::MalformedFrame(field) => write!(f, "{} in {field}", self.code()),
            other => f.write_str(other.code()),
        }
    }
}
impl std::error::Error for TransportError {}

/// A monotonic operation deadline.
#[derive(Clone, Copy, Debug)]
pub struct Deadline(Instant);

impl Deadline {
    /// Creates a deadline after `duration`.
    pub fn after(duration: Duration) -> Self {
        Self(Instant::now() + duration)
    }
    /// Creates a deadline from an absolute instant.
    pub const fn at(instant: Instant) -> Self {
        Self(instant)
    }
    pub(crate) fn remaining(self) -> Result<Duration, TransportError> {
        self.0
            .checked_duration_since(Instant::now())
            .ok_or(TransportError::DeadlineExceeded)
    }
}

/// A canonical hosted scope.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct HostedScope {
    /// Tenant/team identifier.
    pub team: [u8; ID_BYTES],
    /// Repository identifier.
    pub repository: [u8; ID_BYTES],
    /// Authority journal identifier.
    pub authority_journal: [u8; ID_BYTES],
    /// Target log identifier.
    pub target_log: [u8; ID_BYTES],
    /// Human-readable target name, encoded as bounded UTF-8.
    pub target: String,
}

impl HostedScope {
    /// Constructs a scope after checking the target bound.
    pub fn new(
        team: [u8; 16],
        repository: [u8; 16],
        authority_journal: [u8; 16],
        target_log: [u8; 16],
        target: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let target = target.into();
        if target.is_empty() || target.len() > 256 || !target.is_char_boundary(target.len()) {
            return Err(TransportError::MalformedFrame("scope.target"));
        }
        Ok(Self {
            team,
            repository,
            authority_journal,
            target_log,
            target,
        })
    }
}

/// A request body using the exact M7 frame fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedRequest {
    /// Authenticated scope.
    pub scope: HostedScope,
    /// Canonical operation name, usually matching `/m7/<operation>`.
    pub operation: String,
    /// Caller-selected idempotency identifier.
    pub request_id: Vec<u8>,
    /// Expected state revision, where zero means an unversioned read/create.
    pub expected_revision: u64,
    /// Bounded application payload.
    pub payload: Vec<u8>,
}

impl HostedRequest {
    /// Encodes the exact `hostedrequest/v1` body.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.operation.is_empty()
            || self.operation.len() > 128
            || !self.operation.is_ascii()
            || self.operation.contains('/')
        {
            return Err(TransportError::MalformedFrame("operation"));
        }
        if !OPERATIONS.contains(&self.operation.as_str()) {
            return Err(TransportError::UnknownFrame);
        }
        if self.request_id.is_empty()
            || self.request_id.len() > 128
            || self.payload.len() > MAX_PAYLOAD_BYTES
        {
            return Err(TransportError::MalformedFrame("request"));
        }
        let scope_len = 68usize.saturating_add(self.scope.target.len());
        let mut out = Vec::with_capacity(
            REQUEST_TAG
                .len()
                .saturating_add(4)
                .saturating_add(scope_len)
                .saturating_add(4)
                .saturating_add(self.operation.len())
                .saturating_add(4)
                .saturating_add(self.request_id.len())
                .saturating_add(8)
                .saturating_add(4)
                .saturating_add(self.payload.len()),
        );
        out.extend_from_slice(REQUEST_TAG);
        let mut scope = Vec::with_capacity(scope_len);
        put_scope(&mut scope, &self.scope)?;
        put_bytes(&mut out, &scope, "scope")?;
        put_bytes(&mut out, self.operation.as_bytes(), "operation")?;
        put_bytes(&mut out, &self.request_id, "requestID")?;
        out.extend_from_slice(&self.expected_revision.to_be_bytes());
        put_bytes(&mut out, &self.payload, "payload")?;
        bounded(out)
    }

    /// Decodes one canonical request body.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut r = Reader::new(bytes);
        r.tag(REQUEST_TAG)?;
        let scope_bytes = r.bytes(512, "scope")?;
        let mut scope_reader = Reader::new(&scope_bytes);
        let scope = read_scope(&mut scope_reader)?;
        scope_reader.finish()?;
        let operation = read_ascii(&mut r, "operation", 128)?;
        if operation.contains('/') {
            return Err(TransportError::MalformedFrame("operation"));
        }
        if !OPERATIONS.contains(&operation.as_str()) {
            return Err(TransportError::UnknownFrame);
        }
        let request_id = r.bytes(128, "requestID")?;
        if request_id.is_empty() {
            return Err(TransportError::MalformedFrame("requestID"));
        }
        let expected_revision = r.u64("expectedRevision")?;
        let payload = r.bytes(MAX_PAYLOAD_BYTES, "payload")?;
        r.finish()?;
        Ok(Self {
            scope,
            operation,
            request_id,
            expected_revision,
            payload,
        })
    }
}

/// A bounded response body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedResponse {
    /// Echoed request ID.
    pub request_id: Vec<u8>,
    /// Stable outcome token.
    pub outcome: String,
    /// Bounded result bytes.
    pub result: Vec<u8>,
}

impl HostedResponse {
    /// Creates an accepted response.
    pub fn accepted(request_id: Vec<u8>, result: Vec<u8>) -> Result<Self, TransportError> {
        Self::new(request_id, "host-accepted", result)
    }
    /// Creates a response with a bounded outcome.
    pub fn new(
        request_id: Vec<u8>,
        outcome: impl Into<String>,
        result: Vec<u8>,
    ) -> Result<Self, TransportError> {
        let outcome = outcome.into();
        if request_id.is_empty()
            || request_id.len() > 128
            || outcome.is_empty()
            || outcome.len() > 64
            || !outcome.is_ascii()
            || result.len() > MAX_PAYLOAD_BYTES
        {
            return Err(TransportError::MalformedFrame("response"));
        }
        Ok(Self {
            request_id,
            outcome,
            result,
        })
    }
    /// Encodes `hostedresponse/v1`.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        let mut out = Vec::new();
        out.extend_from_slice(RESPONSE_TAG);
        put_bytes(&mut out, &self.request_id, "requestID")?;
        put_bytes(&mut out, self.outcome.as_bytes(), "outcome")?;
        put_bytes(&mut out, &self.result, "result")?;
        bounded(out)
    }
    /// Decodes `hostedresponse/v1`.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut r = Reader::new(bytes);
        r.tag(RESPONSE_TAG)?;
        let request_id = r.bytes(128, "requestID")?;
        let outcome = read_ascii(&mut r, "outcome", 64)?;
        let result = r.bytes(MAX_PAYLOAD_BYTES, "result")?;
        r.finish()?;
        Self::new(request_id, outcome, result)
    }
}

/// A chunk for payloads larger than one application frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chunk {
    /// Zero-based chunk index.
    pub index: u32,
    /// Total chunk count.
    pub total: u32,
    /// SHA-384 digest of the complete object.
    pub object_digest: [u8; 48],
    /// Chunk bytes.
    pub data: Vec<u8>,
}

/// Bounded reassembly of one chunked canonical object.
#[derive(Debug)]
pub struct ChunkAssembler {
    total: u32,
    digest: [u8; 48],
    chunks: BTreeMap<u32, Vec<u8>>,
    bytes: usize,
}

impl ChunkAssembler {
    /// Starts an assembler for one object.
    pub fn new(total: u32, digest: [u8; 48]) -> Result<Self, TransportError> {
        if total == 0 || total > 65_536 {
            return Err(TransportError::MalformedFrame("chunk.total"));
        }
        Ok(Self {
            total,
            digest,
            chunks: BTreeMap::new(),
            bytes: 0,
        })
    }

    /// Adds a chunk while checking its binding and aggregate size.
    pub fn push(&mut self, chunk: Chunk) -> Result<(), TransportError> {
        if chunk.total != self.total
            || chunk.object_digest != self.digest
            || chunk.index >= self.total
            || chunk.data.is_empty()
            || chunk.data.len() > MAX_CHUNK_BYTES
        {
            return Err(TransportError::MalformedFrame("chunk.binding"));
        }
        if self.chunks.contains_key(&chunk.index) {
            return Err(TransportError::MalformedFrame("chunk.duplicate"));
        }
        self.bytes = self
            .bytes
            .checked_add(chunk.data.len())
            .ok_or(TransportError::FrameTooLarge)?;
        if self.bytes > 256 * 1024 * 1024 {
            return Err(TransportError::FrameTooLarge);
        }
        self.chunks.insert(chunk.index, chunk.data);
        Ok(())
    }

    /// Finishes only when all chunks are present and the digest matches.
    pub fn finish(self) -> Result<Vec<u8>, TransportError> {
        if self.chunks.len()
            != usize::try_from(self.total)
                .map_err(|_| TransportError::MalformedFrame("chunk.total"))?
        {
            return Err(TransportError::MalformedFrame("chunk.missing"));
        }
        let mut bytes = Vec::with_capacity(self.bytes);
        for index in 0..self.total {
            bytes.extend_from_slice(
                self.chunks
                    .get(&index)
                    .ok_or(TransportError::MalformedFrame("chunk.missing"))?,
            );
        }
        if digest(&SHA384, &bytes).as_ref() != self.digest {
            return Err(TransportError::MalformedFrame("chunk.digest"));
        }
        Ok(bytes)
    }
}

impl Chunk {
    /// Builds a chunk and checks its local bounds.
    pub fn new(
        index: u32,
        total: u32,
        object_digest: [u8; 48],
        data: Vec<u8>,
    ) -> Result<Self, TransportError> {
        if total == 0 || index >= total || data.is_empty() || data.len() > MAX_CHUNK_BYTES {
            return Err(TransportError::MalformedFrame("chunk"));
        }
        Ok(Self {
            index,
            total,
            object_digest,
            data,
        })
    }

    /// Encodes one bounded `hostedchunk/v1` frame.
    pub fn encode(&self) -> Result<Vec<u8>, TransportError> {
        if self.total == 0
            || self.index >= self.total
            || self.data.is_empty()
            || self.data.len() > MAX_CHUNK_BYTES
        {
            return Err(TransportError::MalformedFrame("chunk"));
        }
        let mut out = Vec::new();
        out.extend_from_slice(CHUNK_TAG);
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.total.to_be_bytes());
        out.extend_from_slice(&self.object_digest);
        put_bytes(&mut out, &self.data, "chunk.data")?;
        bounded(out)
    }

    /// Decodes one canonical `hostedchunk/v1` frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, TransportError> {
        let mut r = Reader::new(bytes);
        r.tag(CHUNK_TAG)?;
        let index = r.u32("chunk.index")?;
        let total = r.u32("chunk.total")?;
        let object_digest = r.fixed::<48>("chunk.digest")?;
        let data = r.bytes(MAX_CHUNK_BYTES, "chunk.data")?;
        r.finish()?;
        Self::new(index, total, object_digest, data)
    }
}

/// A server-side peer role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRole {
    /// Ordinary enrolled client.
    Client,
    /// Independent operator process.
    Operator,
}

/// A configured authenticated peer.
#[derive(Clone, PartialEq, Eq)]
pub struct PeerCredential {
    /// Stable identity string.
    pub identity: String,
    /// Shared credential used to authenticate the transport session.
    pub secret: Zeroizing<Vec<u8>>,
    /// Role granted to the identity.
    pub role: PeerRole,
    /// Allowed scopes; an empty set means all configured scopes.
    pub scopes: BTreeSet<HostedScope>,
}

impl fmt::Debug for PeerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerCredential")
            .field("identity", &self.identity)
            .field("secret", &"<redacted>")
            .field("role", &self.role)
            .field("scopes", &self.scopes)
            .finish()
    }
}

impl PeerCredential {
    /// Creates a client credential.
    pub fn client(identity: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            identity: identity.into(),
            secret: Zeroizing::new(secret.into()),
            role: PeerRole::Client,
            scopes: BTreeSet::new(),
        }
    }
    /// Creates an operator credential.
    pub fn operator(identity: impl Into<String>, secret: impl Into<Vec<u8>>) -> Self {
        Self {
            identity: identity.into(),
            secret: Zeroizing::new(secret.into()),
            role: PeerRole::Operator,
            scopes: BTreeSet::new(),
        }
    }
    /// Adds a scope restriction.
    pub fn allow_scope(mut self, scope: HostedScope) -> Self {
        self.scopes.insert(scope);
        self
    }
}

thread_local! {
    static CURRENT_PEER_IDENTITY: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub(crate) struct PeerIdentityGuard;

impl PeerIdentityGuard {
    pub(crate) fn enter(identity: String) -> Self {
        CURRENT_PEER_IDENTITY.with(|slot| {
            *slot.borrow_mut() = Some(identity);
        });
        Self
    }
}

impl Drop for PeerIdentityGuard {
    fn drop(&mut self) {
        CURRENT_PEER_IDENTITY.with(|slot| {
            *slot.borrow_mut() = None;
        });
    }
}

/// Returns the transport-authenticated peer identity while a [`ServiceHandler`]
/// is synchronously handling its request. Outside that handler callback this
/// returns `None`; the value is never a client-supplied frame field.
pub fn current_peer_identity() -> Option<String> {
    CURRENT_PEER_IDENTITY.with(|slot| slot.borrow().clone())
}

/// A request handler behind the socket listener.
pub trait ServiceHandler: Send + Sync + 'static {
    /// Handles a fully authenticated request.
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError>;

    /// Handles a fully authenticated request with the authenticated peer identity.
    /// The compatibility default deliberately discards the identity for legacy
    /// echo/transport handlers; application adapters must override it.
    fn handle_authenticated(
        &self,
        role: PeerRole,
        _identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self.handle(role, request)
    }
}

impl<F> ServiceHandler for F
where
    F: Fn(PeerRole, HostedRequest) -> Result<HostedResponse, TransportError>
        + Send
        + Sync
        + 'static,
{
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        self(role, request)
    }
}

impl ServiceHandler for Box<dyn ServiceHandler> {
    fn handle(
        &self,
        role: PeerRole,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        (**self).handle(role, request)
    }

    fn handle_authenticated(
        &self,
        role: PeerRole,
        identity: &str,
        request: HostedRequest,
    ) -> Result<HostedResponse, TransportError> {
        (**self).handle_authenticated(role, identity, request)
    }
}

/// A service listener configuration.
#[derive(Clone, Debug)]
pub struct ServiceConfig {
    /// Bind address.
    pub bind: SocketAddr,
    /// Maximum challenge lifetime.
    pub challenge_lifetime: Duration,
    /// Service identity presented in the challenge and pinned by clients.
    pub service_identity: String,
    /// Authenticated peers.
    pub peers: Vec<PeerCredential>,
}

impl ServiceConfig {
    /// A loopback test configuration.
    pub fn loopback(peer: PeerCredential) -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 0)),
            challenge_lifetime: Duration::from_millis(DEFAULT_CHALLENGE_MS),
            service_identity: "service".into(),
            peers: vec![peer],
        }
    }
}

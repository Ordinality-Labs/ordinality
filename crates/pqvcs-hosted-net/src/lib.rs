//! M7 hosted transport substrate.
//!
//! The crate deliberately uses a small synchronous socket protocol.  The wire
//! records are length-prefixed, bounded, canonical and independent of HTTP so
//! the same authenticated exchange can be used by the client and operator
//! processes.  A service adapter can sit behind [`ServiceListener`] without
//! taking a dependency on a database or on a runtime.
//!
//! This is the frame, challenge, chunk, deadline and cancellation substrate
//! for qualification. It is not the TLS 1.3 HTTPS reference transport in the
//! M7 design and must not be presented as a production encrypted endpoint.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod tls;

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::hmac::{sign, Key, HMAC_SHA384};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

/// Maximum encoded frame size, including the frame body but excluding the
/// four-byte socket length prefix.
pub const MAX_FRAME_BYTES: usize = 1_048_576;
/// Maximum application payload carried in one request or response.
pub const MAX_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - 256;
/// Maximum chunk bytes.
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
/// Maximum number of concurrent accepted connections handled per listener.
pub const MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Exact request tag.
pub const REQUEST_TAG: &[u8] = b"pqvcs/hostedrequest/v1\0";
/// Exact response tag.
pub const RESPONSE_TAG: &[u8] = b"pqvcs/hostedresponse/v1\0";
const CHALLENGE_TAG: &[u8] = b"pqvcs/hostedchallenge/v1\0";
const HELLO_TAG: &[u8] = b"pqvcs/hostedhello/v1\0";
const CHUNK_TAG: &[u8] = b"pqvcs/hostedchunk/v1\0";
const SIGNATURE_TAG: &[u8] = b"pqvcs/hosted-auth/v1\0";
const ERROR_TAG: &[u8] = b"pqvcs/hostederror/v1\0";
const ID_BYTES: usize = 16;
const DEFAULT_CHALLENGE_MS: u64 = 30_000;
const MAX_CHALLENGE_LIFETIME_MS: u64 = 60_000;
const MAX_ACTIVE_CHALLENGES: usize = 4_096;
const MAX_REDEEMED_NONCES: usize = 65_536;
pub(crate) const IO_POLL_INTERVAL: Duration = Duration::from_millis(50);
const OPERATIONS: &[&str] = &[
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

/// A cooperative cancellation flag.
#[derive(Clone, Default, Debug)]
pub struct CancellationToken(Arc<std::sync::atomic::AtomicBool>);

impl CancellationToken {
    /// Creates a live token.
    pub fn new() -> Self {
        Self::default()
    }
    /// Marks the operation cancelled.
    pub fn cancel(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
    /// Returns whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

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
    fn remaining(self) -> Result<Duration, TransportError> {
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
        let mut out = Vec::new();
        out.extend_from_slice(REQUEST_TAG);
        let mut scope = Vec::new();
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

pub(crate) struct ChallengeState {
    pub(crate) expires_ms: u64,
    pub(crate) identity: String,
    pub(crate) descriptor: [u8; 48],
    pub(crate) session: [u8; 16],
    pub(crate) used: bool,
}

pub(crate) type RedeemedNonceKey = (String, [u8; 16]);
type AuthFrame = (HostedRequest, [u8; 16], [u8; 16], Vec<u8>);

pub(crate) struct ConnectionPermit {
    active: Arc<AtomicUsize>,
}

impl ConnectionPermit {
    pub(crate) fn try_acquire(active: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= limit {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A real TCP service listener.
pub struct ServiceListener<H> {
    listener: TcpListener,
    config: Arc<ServiceConfig>,
    handler: Arc<H>,
    challenges: Arc<Mutex<BTreeMap<[u8; 16], ChallengeState>>>,
    redeemed_nonces: Arc<Mutex<BTreeMap<RedeemedNonceKey, u64>>>,
    active_connections: Arc<AtomicUsize>,
    max_concurrent_connections: usize,
}

impl<H: ServiceHandler> ServiceListener<H> {
    /// Binds a listener without accepting a connection.
    pub fn bind(config: ServiceConfig, handler: H) -> Result<Self, TransportError> {
        if config.service_identity.is_empty()
            || config.service_identity.len() > 128
            || !config.service_identity.is_ascii()
        {
            return Err(TransportError::MalformedFrame("serviceIdentity"));
        }
        let challenge_lifetime_ms = u64::try_from(config.challenge_lifetime.as_millis())
            .map_err(|_| TransportError::MalformedFrame("challengeLifetime"))?;
        if !(1..=MAX_CHALLENGE_LIFETIME_MS).contains(&challenge_lifetime_ms) {
            return Err(TransportError::MalformedFrame("challengeLifetime"));
        }
        if config.peers.is_empty() {
            return Err(TransportError::MalformedFrame("peerCredential"));
        }
        let mut identities = BTreeSet::new();
        for peer in &config.peers {
            if peer.identity.is_empty()
                || peer.identity.len() > 128
                || !peer.identity.is_ascii()
                || peer.identity == config.service_identity
                || peer.secret.len() < 32
                || !identities.insert(peer.identity.as_str())
            {
                return Err(TransportError::MalformedFrame("peerCredential"));
            }
        }
        let listener = TcpListener::bind(config.bind).map_err(io_error)?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            handler: Arc::new(handler),
            challenges: Arc::new(Mutex::new(BTreeMap::new())),
            redeemed_nonces: Arc::new(Mutex::new(BTreeMap::new())),
            active_connections: Arc::new(AtomicUsize::new(0)),
            max_concurrent_connections: MAX_CONCURRENT_CONNECTIONS,
        })
    }
    #[cfg(test)]
    fn with_max_concurrent_connections(mut self, limit: usize) -> Self {
        self.max_concurrent_connections = limit;
        self
    }
    #[cfg(test)]
    fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }
    /// Actual bound address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.listener.local_addr().map_err(io_error)
    }
    /// Accepts and serves one connection.
    pub fn serve_once(&self) -> Result<(), TransportError> {
        let (mut stream, _) = self.listener.accept().map_err(io_error)?;
        self.serve_stream(&mut stream, &CancellationToken::new())
    }
    /// Runs until the supplied cancellation token is set.
    pub fn serve_until(&self, cancel: &CancellationToken) -> Result<(), TransportError> {
        self.listener.set_nonblocking(true).map_err(io_error)?;
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        while !cancel.is_cancelled() {
            workers.retain(|handle| !handle.is_finished());
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    let Some(permit) = ConnectionPermit::try_acquire(
                        &self.active_connections,
                        self.max_concurrent_connections,
                    ) else {
                        drop(stream);
                        continue;
                    };
                    let config = Arc::clone(&self.config);
                    let handler = Arc::clone(&self.handler);
                    let challenges = Arc::clone(&self.challenges);
                    let redeemed_nonces = Arc::clone(&self.redeemed_nonces);
                    let worker_cancel = cancel.clone();
                    if let Ok(handle) = std::thread::Builder::new().spawn(move || {
                        let _permit = permit;
                        let _ = serve_tcp_stream(
                            &mut stream,
                            &config,
                            handler.as_ref(),
                            &challenges,
                            &redeemed_nonces,
                            &worker_cancel,
                        );
                    }) {
                        workers.push(handle);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(error) => return Err(io_error(error)),
            }
        }
        for handle in workers {
            let _ = handle.join();
        }
        Ok(())
    }
    fn serve_stream(
        &self,
        stream: &mut TcpStream,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        serve_tcp_stream(
            stream,
            &self.config,
            self.handler.as_ref(),
            &self.challenges,
            &self.redeemed_nonces,
            cancel,
        )
    }
}

fn serve_tcp_stream<H: ServiceHandler>(
    stream: &mut TcpStream,
    config: &ServiceConfig,
    handler: &H,
    challenges: &Mutex<BTreeMap<[u8; 16], ChallengeState>>,
    redeemed_nonces: &Mutex<BTreeMap<RedeemedNonceKey, u64>>,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    stream.set_nonblocking(false).map_err(io_error)?;
    stream
        .set_read_timeout(Some(IO_POLL_INTERVAL))
        .map_err(io_error)?;
    stream
        .set_write_timeout(Some(IO_POLL_INTERVAL))
        .map_err(io_error)?;
    serve_framed_session(stream, config, handler, challenges, redeemed_nonces, cancel)
}

pub(crate) fn serve_framed_session<S: Read + Write, H: ServiceHandler>(
    stream: &mut S,
    config: &ServiceConfig,
    handler: &H,
    challenge_table: &Mutex<BTreeMap<[u8; 16], ChallengeState>>,
    nonce_table: &Mutex<BTreeMap<RedeemedNonceKey, u64>>,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    {
        let hello = read_frame(stream, Deadline::after(Duration::from_secs(5)), cancel)?;
        let (identity, request, request_descriptor) = decode_hello(&hello)?;
        let peer = config
            .peers
            .iter()
            .find(|p| p.identity == identity)
            .ok_or_else(|| {
                let _ = write_frame(
                    stream,
                    &encode_error(TransportError::AuthenticationFailed),
                    Deadline::after(Duration::from_secs(5)),
                    cancel,
                );
                TransportError::AuthenticationFailed
            })?;
        if !peer.scopes.is_empty() && !peer.scopes.contains(&request.scope) {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::ScopeDenied),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::ScopeDenied);
        }
        let session = random_id()?;
        let token = random_id()?;
        let now = now_ms();
        let lifetime_ms = u64::try_from(config.challenge_lifetime.as_millis())
            .map_err(|_| TransportError::MalformedFrame("challengeLifetime"))?;
        let expires_ms = now
            .checked_add(lifetime_ms)
            .ok_or(TransportError::MalformedFrame("challengeLifetime"))?;
        let challenge = ChallengeState {
            expires_ms,
            identity: identity.clone(),
            descriptor: request_descriptor,
            session,
            used: false,
        };
        let mut challenges = challenge_table
            .lock()
            .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
        challenges.retain(|_, value| value.expires_ms > now && !value.used);
        if challenges.len() >= MAX_ACTIVE_CHALLENGES {
            return Err(TransportError::CapacityExceeded);
        }
        challenges.insert(token, challenge);
        drop(challenges);
        write_frame(
            stream,
            &encode_challenge(&config.service_identity, token, session, expires_ms)?,
            Deadline::after(Duration::from_secs(5)),
            cancel,
        )?;
        let frame = read_frame(stream, Deadline::after(Duration::from_secs(30)), cancel)?;
        let (request, token, nonce, signature) = decode_auth_frame(&frame)?;
        let mut state = challenge_table
            .lock()
            .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
        let Some(challenge) = state.get_mut(&token) else {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::StaleChallenge),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::StaleChallenge);
        };
        if challenge.used
            || challenge.expires_ms <= now_ms()
            || challenge.identity != identity
            || challenge.descriptor != request_descriptor
        {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::StaleChallenge),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::StaleChallenge);
        }
        if descriptor(&request)? != challenge.descriptor {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::AuthenticationFailed),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::AuthenticationFailed);
        }
        let expected = sign_bytes(
            &peer.secret,
            &auth_material(&request, token, nonce, challenge.session)?,
        );
        if !constant_time_eq(&signature, &expected) {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::AuthenticationFailed),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::AuthenticationFailed);
        }
        if !peer.scopes.is_empty() && !peer.scopes.contains(&request.scope) {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::ScopeDenied),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::ScopeDenied);
        }
        let mut nonces = nonce_table
            .lock()
            .map_err(|_| TransportError::Rejected("nonce lock poisoned".into()))?;
        let now = now_ms();
        nonces.retain(|_, expires| *expires > now);
        let nonce_key = (identity.clone(), nonce);
        if nonces.contains_key(&nonce_key) {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::StaleChallenge),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::StaleChallenge);
        }
        if nonces.len() >= MAX_REDEEMED_NONCES {
            let _ = write_frame(
                stream,
                &encode_error(TransportError::CapacityExceeded),
                Deadline::after(Duration::from_secs(5)),
                cancel,
            );
            return Err(TransportError::CapacityExceeded);
        }
        nonces.insert(nonce_key, challenge.expires_ms);
        drop(nonces);
        challenge.used = true;
        let session = challenge.session;
        drop(state);
        CURRENT_PEER_IDENTITY.with(|slot| {
            *slot.borrow_mut() = Some(identity.clone());
        });
        let handled = handler.handle_authenticated(peer.role, &identity, request);
        CURRENT_PEER_IDENTITY.with(|slot| {
            *slot.borrow_mut() = None;
        });
        let response = match handled {
            Ok(response) => response,
            Err(error) => {
                let _ = write_frame(
                    stream,
                    &encode_error(error.clone()),
                    Deadline::after(Duration::from_secs(5)),
                    cancel,
                );
                return Err(error);
            }
        };
        let response_bytes = response.encode()?;
        let signature = sign_bytes(
            &peer.secret,
            &response_material(&response_bytes, token, session, request_descriptor)?,
        );
        write_frame(
            stream,
            &encode_auth_response(&response_bytes, token, session, &signature)?,
            Deadline::after(Duration::from_secs(30)),
            cancel,
        )
    }
}

/// A client-side authenticated transport.
#[derive(Clone, Debug)]
pub struct AuthenticatedClient {
    /// Service endpoint.
    pub endpoint: SocketAddr,
    /// Credential presented to the service.
    pub credential: PeerCredential,
    /// Expected service identity pinned by the caller.
    pub service_identity: String,
}

/// Client transport contract.
pub trait HostedTransport {
    /// Exchanges one bounded authenticated request.
    fn exchange(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError>;
}

impl AuthenticatedClient {
    /// Creates a client for a numeric endpoint.
    pub fn new(endpoint: SocketAddr, credential: PeerCredential) -> Self {
        Self {
            endpoint,
            credential,
            service_identity: "service".into(),
        }
    }
    /// Creates a client with an explicit pinned service identity.
    pub fn with_service_identity(
        endpoint: SocketAddr,
        credential: PeerCredential,
        service_identity: impl Into<String>,
    ) -> Self {
        Self {
            endpoint,
            credential,
            service_identity: service_identity.into(),
        }
    }
    /// Resolves a host:port endpoint and rejects URLs, paths and redirects.
    pub fn resolve(
        endpoint: impl ToSocketAddrs,
        credential: PeerCredential,
    ) -> Result<Self, TransportError> {
        let addresses = endpoint
            .to_socket_addrs()
            .map_err(io_error)?
            .collect::<Vec<_>>();
        let [addr] = addresses.as_slice() else {
            return Err(TransportError::RedirectDenied);
        };
        Ok(Self::new(*addr, credential))
    }
}

impl HostedTransport for AuthenticatedClient {
    fn exchange(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        request.encode()?;
        let mut stream =
            TcpStream::connect_timeout(&self.endpoint, deadline.remaining()?).map_err(io_error)?;
        stream
            .set_read_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        stream
            .set_write_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        client_framed_exchange(
            &mut stream,
            &self.credential,
            &self.service_identity,
            request,
            deadline,
            cancel,
        )
    }
}

/// Performs the canonical hello/challenge/authenticated-frame exchange over any
/// established readable and writable stream. Callers are responsible for
/// authenticating the channel itself before invoking this exchange.
pub(crate) fn client_framed_exchange<S: Read + Write>(
    stream: &mut S,
    credential: &PeerCredential,
    expected_service_identity: &str,
    request: HostedRequest,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<HostedResponse, TransportError> {
    {
        let descriptor = descriptor(&request)?;
        write_frame(
            stream,
            &encode_hello(&credential.identity, &request, descriptor)?,
            deadline,
            cancel,
        )?;
        let challenge = read_frame(stream, deadline, cancel)?;
        let (service_identity, token, session, expires_ms) = decode_challenge_or_error(&challenge)?;
        if service_identity != expected_service_identity {
            return Err(TransportError::AuthenticationFailed);
        }
        if expires_ms <= now_ms() {
            return Err(TransportError::StaleChallenge);
        }
        let nonce = random_id()?;
        let signature = sign_bytes(
            &credential.secret,
            &auth_material(&request, token, nonce, session)?,
        );
        let frame = encode_auth_frame(&request, token, nonce, &signature)?;
        write_frame(stream, &frame, deadline, cancel)?;
        let response = read_frame(stream, deadline, cancel)?;
        let response = decode_auth_response_or_error(
            &response,
            &credential.secret,
            token,
            session,
            descriptor,
        )?;
        if response.request_id != request.request_id {
            return Err(TransportError::MalformedFrame("response.requestID"));
        }
        Ok(response)
    }
}

/// Operator transport contract.
pub trait OperatorTransport {
    /// Exchanges an operator request with the operator role enforced.
    fn exchange_operator(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError>;
}

/// Operator client.
#[derive(Clone, Debug)]
pub struct OperatorClient(pub AuthenticatedClient);

impl OperatorClient {
    /// Creates an operator client and rejects a non-operator credential.
    pub fn new(endpoint: SocketAddr, credential: PeerCredential) -> Result<Self, TransportError> {
        if credential.role != PeerRole::Operator {
            return Err(TransportError::AuthenticationFailed);
        }
        Ok(Self(AuthenticatedClient::new(endpoint, credential)))
    }
}

impl OperatorTransport for OperatorClient {
    fn exchange_operator(
        &self,
        request: HostedRequest,
        deadline: Deadline,
        cancel: &CancellationToken,
    ) -> Result<HostedResponse, TransportError> {
        self.0.exchange(request, deadline, cancel)
    }
}

fn put_scope(out: &mut Vec<u8>, scope: &HostedScope) -> Result<(), TransportError> {
    out.extend_from_slice(&scope.team);
    out.extend_from_slice(&scope.repository);
    out.extend_from_slice(&scope.authority_journal);
    out.extend_from_slice(&scope.target_log);
    put_bytes(out, scope.target.as_bytes(), "scope.target")
}
fn read_scope(r: &mut Reader<'_>) -> Result<HostedScope, TransportError> {
    let team = r.fixed::<16>("scope.team")?;
    let repository = r.fixed::<16>("scope.repository")?;
    let authority_journal = r.fixed::<16>("scope.authorityJournal")?;
    let target_log = r.fixed::<16>("scope.targetLog")?;
    let target = String::from_utf8(r.bytes(256, "scope.target")?)
        .map_err(|_| TransportError::MalformedFrame("scope.target"))?;
    HostedScope::new(team, repository, authority_journal, target_log, target)
}
fn put_bytes(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<(), TransportError> {
    let len = u32::try_from(bytes.len()).map_err(|_| TransportError::MalformedFrame(field))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
fn read_ascii(
    r: &mut Reader<'_>,
    field: &'static str,
    max: usize,
) -> Result<String, TransportError> {
    let bytes = r.bytes(max, field)?;
    if !bytes.is_ascii() || bytes.is_empty() {
        return Err(TransportError::MalformedFrame(field));
    }
    String::from_utf8(bytes).map_err(|_| TransportError::MalformedFrame(field))
}
fn bounded(bytes: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    if bytes.len() > MAX_FRAME_BYTES {
        Err(TransportError::FrameTooLarge)
    } else {
        Ok(bytes)
    }
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
fn random_id() -> Result<[u8; 16], TransportError> {
    let mut id = [0u8; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| TransportError::Io("secure randomness unavailable".into()))?;
    Ok(id)
}
pub(crate) fn sign_bytes(secret: &[u8], bytes: &[u8]) -> Vec<u8> {
    let key = Key::new(HMAC_SHA384, secret);
    sign(&key, &[SIGNATURE_TAG, bytes].concat())
        .as_ref()
        .to_vec()
}
pub(crate) fn descriptor(request: &HostedRequest) -> Result<[u8; 48], TransportError> {
    let bytes = request.encode()?;
    let d = digest(&SHA384, &bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    Ok(out)
}
pub(crate) fn auth_material(
    request: &HostedRequest,
    token: [u8; 16],
    nonce: [u8; 16],
    session: [u8; 16],
) -> Result<Vec<u8>, TransportError> {
    let mut out = request.encode()?;
    out.extend_from_slice(&token);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&session);
    Ok(out)
}
fn response_material(
    response: &[u8],
    token: [u8; 16],
    session: [u8; 16],
    request_descriptor: [u8; 48],
) -> Result<Vec<u8>, TransportError> {
    if response.len() > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge);
    }
    let mut out = Vec::with_capacity(response.len() + 80);
    out.extend_from_slice(response);
    out.extend_from_slice(&token);
    out.extend_from_slice(&session);
    out.extend_from_slice(&request_descriptor);
    Ok(out)
}
pub(crate) fn encode_hello(
    identity: &str,
    request: &HostedRequest,
    descriptor: [u8; 48],
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    out.extend_from_slice(HELLO_TAG);
    put_bytes(&mut out, identity.as_bytes(), "identity")?;
    out.extend_from_slice(&descriptor);
    out.extend_from_slice(&request.encode()?);
    bounded(out)
}
fn decode_hello(bytes: &[u8]) -> Result<(String, HostedRequest, [u8; 48]), TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(HELLO_TAG)?;
    let identity = read_ascii(&mut r, "identity", 128)?;
    let descriptor = r.fixed::<48>("descriptor")?;
    let request = HostedRequest::decode(r.rest())?;
    Ok((identity, request, descriptor))
}
pub(crate) fn encode_challenge(
    service_identity: &str,
    token: [u8; 16],
    session: [u8; 16],
    expires_ms: u64,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    out.extend_from_slice(CHALLENGE_TAG);
    put_bytes(&mut out, service_identity.as_bytes(), "serviceIdentity")?;
    out.extend_from_slice(&token);
    out.extend_from_slice(&session);
    out.extend_from_slice(&expires_ms.to_be_bytes());
    bounded(out)
}
pub(crate) fn encode_error(error: TransportError) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(ERROR_TAG);
    let _ = put_bytes(&mut out, error.code().as_bytes(), "error");
    out
}
pub(crate) fn decode_challenge(
    bytes: &[u8],
) -> Result<(String, [u8; 16], [u8; 16], u64), TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(CHALLENGE_TAG)?;
    let service_identity = read_ascii(&mut r, "serviceIdentity", 128)?;
    let token = r.fixed::<16>("token")?;
    let session = r.fixed::<16>("session")?;
    let exp = r.u64("expiresMs")?;
    r.finish()?;
    Ok((service_identity, token, session, exp))
}
pub(crate) fn decode_challenge_or_error(
    bytes: &[u8],
) -> Result<(String, [u8; 16], [u8; 16], u64), TransportError> {
    if bytes.starts_with(ERROR_TAG) {
        let mut r = Reader::new(bytes);
        r.tag(ERROR_TAG)?;
        let code = r.bytes(64, "error")?;
        r.finish()?;
        return Err(decode_error_code(&code));
    }
    decode_challenge(bytes)
}
pub(crate) fn decode_error_code(code: &[u8]) -> TransportError {
    match code {
        b"ERR_NET_AUTH" => TransportError::AuthenticationFailed,
        b"ERR_NET_SCOPE" => TransportError::ScopeDenied,
        b"ERR_NET_STALE_CHALLENGE" => TransportError::StaleChallenge,
        b"ERR_NET_LIMIT" => TransportError::CapacityExceeded,
        b"ERR_NET_FRAME_TOO_LARGE" => TransportError::FrameTooLarge,
        _ => TransportError::Rejected(String::from_utf8_lossy(code).into_owned()),
    }
}
pub(crate) fn encode_auth_frame(
    request: &HostedRequest,
    token: [u8; 16],
    nonce: [u8; 16],
    signature: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    out.extend_from_slice(REQUEST_TAG);
    out.extend_from_slice(&token);
    out.extend_from_slice(&nonce);
    put_bytes(&mut out, signature, "signature")?;
    put_bytes(&mut out, &request.encode()?, "request")?;
    bounded(out)
}
fn decode_auth_frame(bytes: &[u8]) -> Result<AuthFrame, TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(REQUEST_TAG)?;
    let token = r.fixed::<16>("token")?;
    let nonce = r.fixed::<16>("nonce")?;
    let signature = r.bytes(64, "signature")?;
    let request = HostedRequest::decode(r.bytes(MAX_FRAME_BYTES, "request")?.as_slice())?;
    r.finish()?;
    Ok((request, token, nonce, signature))
}
fn encode_auth_response(
    response: &[u8],
    token: [u8; 16],
    session: [u8; 16],
    signature: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    out.extend_from_slice(RESPONSE_TAG);
    out.extend_from_slice(&token);
    out.extend_from_slice(&session);
    put_bytes(&mut out, signature, "response.signature")?;
    put_bytes(&mut out, response, "response")?;
    bounded(out)
}
fn decode_auth_response_or_error(
    bytes: &[u8],
    secret: &[u8],
    expected_token: [u8; 16],
    expected_session: [u8; 16],
    request_descriptor: [u8; 48],
) -> Result<HostedResponse, TransportError> {
    if bytes.starts_with(ERROR_TAG) {
        let mut r = Reader::new(bytes);
        r.tag(ERROR_TAG)?;
        let code = r.bytes(64, "error")?;
        r.finish()?;
        return Err(decode_error_code(&code));
    }
    let mut r = Reader::new(bytes);
    r.tag(RESPONSE_TAG)?;
    let token = r.fixed::<16>("response.token")?;
    let session = r.fixed::<16>("response.session")?;
    let signature = r.bytes(64, "response.signature")?;
    let response_bytes = r.bytes(MAX_FRAME_BYTES, "response")?;
    r.finish()?;
    if token != expected_token || session != expected_session {
        return Err(TransportError::AuthenticationFailed);
    }
    let expected = sign_bytes(
        secret,
        &response_material(&response_bytes, token, session, request_descriptor)?,
    );
    if !constant_time_eq(&signature, &expected) {
        return Err(TransportError::AuthenticationFailed);
    }
    HostedResponse::decode(&response_bytes)
}
pub(crate) fn write_frame<S: Write>(
    stream: &mut S,
    body: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge);
    };
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    };
    let len = u32::try_from(body.len())
        .map_err(|_| TransportError::FrameTooLarge)?
        .to_be_bytes();
    write_all_until(stream, &len, deadline, cancel)?;
    write_all_until(stream, body, deadline, cancel)
}
pub(crate) fn read_frame<S: Read>(
    stream: &mut S,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, TransportError> {
    if cancel.is_cancelled() {
        return Err(TransportError::Cancelled);
    };
    let mut len = [0u8; 4];
    read_exact_until(stream, &mut len, deadline, cancel)?;
    let size =
        usize::try_from(u32::from_be_bytes(len)).map_err(|_| TransportError::FrameTooLarge)?;
    if size > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge);
    };
    let mut body = vec![0u8; size];
    read_exact_until(stream, &mut body, deadline, cancel)?;
    Ok(body)
}
fn read_exact_until<S: Read>(
    stream: &mut S,
    buffer: &mut [u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    let mut offset = 0;
    while offset < buffer.len() {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        deadline.remaining()?;
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => {
                return Err(TransportError::Io(
                    std::io::Error::from(std::io::ErrorKind::UnexpectedEof).to_string(),
                ));
            }
            Ok(read) => offset += read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(io_error(error)),
        }
    }
    Ok(())
}

fn write_all_until<S: Write>(
    stream: &mut S,
    buffer: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    let mut offset = 0;
    while offset < buffer.len() {
        if cancel.is_cancelled() {
            return Err(TransportError::Cancelled);
        }
        deadline.remaining()?;
        match stream.write(&buffer[offset..]) {
            Ok(0) => return Err(TransportError::Io("socket write returned zero".into())),
            Ok(written) => offset += written,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(io_error(error)),
        }
    }
    Ok(())
}
fn io_error(error: std::io::Error) -> TransportError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        TransportError::DeadlineExceeded
    } else {
        TransportError::Io(error.to_string())
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    fn tag(&mut self, tag: &[u8]) -> Result<(), TransportError> {
        if self.bytes.get(..tag.len()) != Some(tag) {
            return Err(TransportError::UnknownFrame);
        }
        self.pos = tag.len();
        Ok(())
    }
    fn fixed<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], TransportError> {
        let end = self
            .pos
            .checked_add(N)
            .ok_or(TransportError::MalformedFrame(field))?;
        let bytes = self
            .bytes
            .get(self.pos..end)
            .ok_or(TransportError::MalformedFrame(field))?;
        self.pos = end;
        let mut out = [0u8; N];
        out.copy_from_slice(bytes);
        Ok(out)
    }
    fn bytes(&mut self, max: usize, field: &'static str) -> Result<Vec<u8>, TransportError> {
        let len_bytes = self.fixed::<4>(field)?;
        let len = usize::try_from(u32::from_be_bytes(len_bytes))
            .map_err(|_| TransportError::MalformedFrame(field))?;
        if len > max {
            return Err(if field == "payload" || field == "request" {
                TransportError::FrameTooLarge
            } else {
                TransportError::MalformedFrame(field)
            });
        }
        let end = self
            .pos
            .checked_add(len)
            .ok_or(TransportError::MalformedFrame(field))?;
        let out = self
            .bytes
            .get(self.pos..end)
            .ok_or(TransportError::MalformedFrame(field))?
            .to_vec();
        self.pos = end;
        Ok(out)
    }
    fn u64(&mut self, field: &'static str) -> Result<u64, TransportError> {
        Ok(u64::from_be_bytes(self.fixed::<8>(field)?))
    }
    fn u32(&mut self, field: &'static str) -> Result<u32, TransportError> {
        Ok(u32::from_be_bytes(self.fixed::<4>(field)?))
    }
    fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }
    fn finish(&self) -> Result<(), TransportError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(TransportError::MalformedFrame("trailing"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> HostedScope {
        HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap()
    }
    fn request() -> HostedRequest {
        HostedRequest {
            scope: scope(),
            operation: "status".into(),
            request_id: b"r1".to_vec(),
            expected_revision: 0,
            payload: b"hello".to_vec(),
        }
    }
    fn credential() -> PeerCredential {
        PeerCredential::client("client", b"test-peer-secret-32-bytes-long!!!!".to_vec())
    }
    fn raw_start(addr: SocketAddr, request: &HostedRequest) -> (TcpStream, [u8; 16], [u8; 16]) {
        let descriptor = descriptor(request).unwrap();
        let mut stream = TcpStream::connect(addr).unwrap();
        let deadline = Deadline::after(Duration::from_secs(2));
        let cancel = CancellationToken::new();
        write_frame(
            &mut stream,
            &encode_hello("client", request, descriptor).unwrap(),
            deadline,
            &cancel,
        )
        .unwrap();
        let challenge =
            decode_challenge(&read_frame(&mut stream, deadline, &cancel).unwrap()).unwrap();
        (stream, challenge.1, challenge.2)
    }
    fn raw_auth(
        stream: &mut TcpStream,
        request: &HostedRequest,
        token: [u8; 16],
        session: [u8; 16],
        nonce: [u8; 16],
    ) -> Result<HostedResponse, TransportError> {
        let deadline = Deadline::after(Duration::from_secs(2));
        let cancel = CancellationToken::new();
        let signature = sign_bytes(
            b"test-peer-secret-32-bytes-long!!!!",
            &auth_material(request, token, nonce, session)?,
        );
        write_frame(
            stream,
            &encode_auth_frame(request, token, nonce, &signature)?,
            deadline,
            &cancel,
        )?;
        decode_auth_response_or_error(
            &read_frame(stream, deadline, &cancel)?,
            b"test-peer-secret-32-bytes-long!!!!",
            token,
            session,
            descriptor(request)?,
        )
    }
    #[test]
    fn request_roundtrip_is_canonical() {
        let r = request();
        assert_eq!(HostedRequest::decode(&r.encode().unwrap()).unwrap(), r);
    }
    #[test]
    fn unknown_operations_are_rejected_before_dispatch() {
        let mut invalid = request();
        invalid.operation = "unknown-operation".into();
        assert_eq!(invalid.encode().unwrap_err(), TransportError::UnknownFrame);
    }
    #[test]
    fn response_roundtrip_is_canonical() {
        let r = HostedResponse::accepted(b"r1".to_vec(), b"ok".to_vec()).unwrap();
        assert_eq!(HostedResponse::decode(&r.encode().unwrap()).unwrap(), r);
    }
    #[test]
    fn authenticated_response_rejects_tampering_wrong_session_and_plaintext() {
        let secret = b"test-peer-secret-32-bytes-long!!!!";
        let token = [7; 16];
        let session = [8; 16];
        let request_descriptor = [9; 48];
        let response = HostedResponse::accepted(b"r1".to_vec(), b"ok".to_vec())
            .unwrap()
            .encode()
            .unwrap();
        let signature = sign_bytes(
            secret,
            &response_material(&response, token, session, request_descriptor).unwrap(),
        );
        let frame = encode_auth_response(&response, token, session, &signature).unwrap();
        assert_eq!(
            decode_auth_response_or_error(&frame, secret, token, session, request_descriptor)
                .unwrap()
                .result,
            b"ok"
        );
        let mut tampered = frame.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert_eq!(
            decode_auth_response_or_error(&tampered, secret, token, session, request_descriptor)
                .unwrap_err(),
            TransportError::AuthenticationFailed
        );
        assert_eq!(
            decode_auth_response_or_error(&frame, secret, token, [3; 16], request_descriptor)
                .unwrap_err(),
            TransportError::AuthenticationFailed
        );
        assert!(decode_auth_response_or_error(
            &response,
            secret,
            token,
            session,
            request_descriptor
        )
        .is_err());
    }

    #[test]
    fn chunk_roundtrip_and_reassembly_are_bounded() {
        let bytes = b"a larger object".to_vec();
        let digest = {
            let mut out = [0_u8; 48];
            out.copy_from_slice(digest(&SHA384, &bytes).as_ref());
            out
        };
        let first = Chunk::new(0, 2, digest, bytes[..7].to_vec()).unwrap();
        let second = Chunk::new(1, 2, digest, bytes[7..].to_vec()).unwrap();
        let mut assembler = ChunkAssembler::new(2, digest).unwrap();
        assembler
            .push(Chunk::decode(&first.encode().unwrap()).unwrap())
            .unwrap();
        assembler
            .push(Chunk::decode(&second.encode().unwrap()).unwrap())
            .unwrap();
        assert_eq!(assembler.finish().unwrap(), bytes);
    }
    #[test]
    fn public_chunk_fields_cannot_bypass_bounds() {
        let invalid = Chunk {
            index: 2,
            total: 2,
            object_digest: [0; 48],
            data: vec![1],
        };
        assert_eq!(
            invalid.encode().unwrap_err(),
            TransportError::MalformedFrame("chunk")
        );
        let mut assembler = ChunkAssembler::new(1, [0; 48]).unwrap();
        assert_eq!(
            assembler
                .push(Chunk {
                    index: 1,
                    total: 1,
                    object_digest: [0; 48],
                    data: vec![1],
                })
                .unwrap_err(),
            TransportError::MalformedFrame("chunk.binding")
        );
    }
    #[test]
    fn socket_exchange_authenticates_and_scopes() {
        let peer = credential();
        let service = ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, b"ok".to_vec()),
        )
        .unwrap();
        let addr = service.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let thread = std::thread::spawn(move || service.serve_once());
        let c = AuthenticatedClient::new(addr, peer);
        let response = c
            .exchange(request(), Deadline::after(Duration::from_secs(2)), &cancel)
            .unwrap();
        assert_eq!(response.outcome, "host-accepted");
        thread.join().unwrap().unwrap();
    }
    #[test]
    fn oversized_and_unknown_frames_are_rejected() {
        let mut oversized = request();
        oversized.payload = vec![0; MAX_PAYLOAD_BYTES + 1];
        assert_eq!(
            oversized.encode().unwrap_err(),
            TransportError::MalformedFrame("request")
        );
        assert_eq!(
            HostedRequest::decode(b"pqvcs/unknown/v1\0").unwrap_err(),
            TransportError::UnknownFrame
        );
    }

    struct TestAddrs(Vec<SocketAddr>);
    impl ToSocketAddrs for TestAddrs {
        type Iter = std::vec::IntoIter<SocketAddr>;
        fn to_socket_addrs(&self) -> std::io::Result<Self::Iter> {
            Ok(self.0.clone().into_iter())
        }
    }

    #[test]
    fn endpoint_resolution_rejects_empty_and_multi_address_redirects() {
        let first = SocketAddr::from(([127, 0, 0, 1], 8080));
        let second = SocketAddr::from(([127, 0, 0, 1], 8081));
        for addresses in [vec![], vec![first, second]] {
            assert_eq!(
                AuthenticatedClient::resolve(TestAddrs(addresses), credential()).unwrap_err(),
                TransportError::RedirectDenied
            );
        }
        assert_eq!(
            AuthenticatedClient::resolve(TestAddrs(vec![first]), credential())
                .unwrap()
                .endpoint,
            first
        );
    }

    #[test]
    fn wrong_identity_is_denied_before_a_challenge() {
        let service = ServiceListener::bind(
            ServiceConfig::loopback(credential()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, Vec::new()),
        )
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let client = AuthenticatedClient::new(
            addr,
            PeerCredential::client("stranger", b"test-peer-secret-32-bytes-long!!!!".to_vec()),
        );
        assert_eq!(
            client
                .exchange(
                    request(),
                    Deadline::after(Duration::from_secs(2)),
                    &CancellationToken::new()
                )
                .unwrap_err(),
            TransportError::AuthenticationFailed
        );
        assert_eq!(
            thread.join().unwrap().unwrap_err(),
            TransportError::AuthenticationFailed
        );
    }

    #[test]
    fn handler_refusal_is_returned_as_a_classified_error() {
        let service = ServiceListener::bind(ServiceConfig::loopback(credential()), |_, _| {
            Err(TransportError::Rejected("not dispatchable".into()))
        })
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let client = AuthenticatedClient::new(addr, credential());
        let error = client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert!(
            matches!(error, TransportError::Rejected(message) if message == "ERR_NET_REJECTED")
        );
        assert!(matches!(
            thread.join().unwrap().unwrap_err(),
            TransportError::Rejected(message) if message == "not dispatchable"
        ));
    }

    #[test]
    fn unexpected_service_identity_is_rejected_before_authentication() {
        let service = ServiceListener::bind(
            ServiceConfig::loopback(credential()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, Vec::new()),
        )
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let client =
            AuthenticatedClient::with_service_identity(addr, credential(), "other-service");
        assert_eq!(
            client
                .exchange(
                    request(),
                    Deadline::after(Duration::from_secs(2)),
                    &CancellationToken::new()
                )
                .unwrap_err(),
            TransportError::AuthenticationFailed
        );
        let _ = thread.join();
    }

    #[test]
    fn wrong_secret_is_denied() {
        let configured = credential();
        let service = ServiceListener::bind(
            ServiceConfig::loopback(configured),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, Vec::new()),
        )
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let client = AuthenticatedClient::new(
            addr,
            PeerCredential::client("client", b"different-peer-secret-32-bytes-long".to_vec()),
        );
        let err = client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!(err, TransportError::AuthenticationFailed);
        let _ = thread.join();
    }

    #[test]
    fn changed_authenticated_body_is_denied() {
        let peer = credential();
        let service = ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |_, r: HostedRequest| HostedResponse::accepted(r.request_id, r.payload),
        )
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let request = request();
        let (mut stream, token, session) = raw_start(addr, &request);
        let mut changed = request;
        changed.payload = b"changed".to_vec();
        let nonce = random_id().unwrap();
        let signature = sign_bytes(
            &peer.secret,
            &auth_material(&changed, token, nonce, session).unwrap(),
        );
        write_frame(
            &mut stream,
            &encode_auth_frame(&changed, token, nonce, &signature).unwrap(),
            Deadline::after(Duration::from_secs(2)),
            &CancellationToken::new(),
        )
        .unwrap();
        let result = decode_auth_response_or_error(
            &read_frame(
                &mut stream,
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap(),
            &peer.secret,
            token,
            session,
            descriptor(&changed).unwrap(),
        );
        assert_eq!(result.unwrap_err(), TransportError::AuthenticationFailed);
        let _ = thread.join();
    }

    #[test]
    fn denied_scope_never_reaches_handler() {
        let peer = credential()
            .allow_scope(HostedScope::new([8; 16], [2; 16], [3; 16], [4; 16], "target").unwrap());
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let called = Arc::clone(&calls);
        let service = ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            move |_, r: HostedRequest| {
                called.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                HostedResponse::accepted(r.request_id, Vec::new())
            },
        )
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let client = AuthenticatedClient::new(addr, peer);
        let error = client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!(error, TransportError::ScopeDenied);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            thread.join().unwrap().unwrap_err(),
            TransportError::ScopeDenied
        );
    }

    #[test]
    fn expired_challenge_is_refused() {
        let peer = credential();
        let mut config = ServiceConfig::loopback(peer.clone());
        config.challenge_lifetime = Duration::from_millis(1);
        let service = ServiceListener::bind(config, |_, r: HostedRequest| {
            HostedResponse::accepted(r.request_id, Vec::new())
        })
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let request = request();
        let (mut stream, token, session) = raw_start(addr, &request);
        std::thread::sleep(Duration::from_millis(10));
        let error =
            raw_auth(&mut stream, &request, token, session, random_id().unwrap()).unwrap_err();
        assert_eq!(error, TransportError::StaleChallenge);
        assert_eq!(
            thread.join().unwrap().unwrap_err(),
            TransportError::StaleChallenge
        );
    }

    #[test]
    fn challenge_and_nonce_are_single_use() {
        let peer = credential();
        let service =
            ServiceListener::bind(ServiceConfig::loopback(peer), |_, r: HostedRequest| {
                HostedResponse::accepted(r.request_id, Vec::new())
            })
            .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let first = service.serve_once();
            let second = service.serve_once();
            let third = service.serve_once();
            (first, second, third)
        });

        let request = request();
        let nonce = random_id().unwrap();
        let (mut first, first_token, first_session) = raw_start(addr, &request);
        raw_auth(&mut first, &request, first_token, first_session, nonce).unwrap();

        let (mut second, _, _) = raw_start(addr, &request);
        assert_eq!(
            raw_auth(&mut second, &request, first_token, first_session, nonce).unwrap_err(),
            TransportError::StaleChallenge
        );

        let (mut third, third_token, third_session) = raw_start(addr, &request);
        assert_eq!(
            raw_auth(&mut third, &request, third_token, third_session, nonce).unwrap_err(),
            TransportError::StaleChallenge
        );

        let (first_result, second_result, third_result) = thread.join().unwrap();
        assert!(first_result.is_ok());
        assert_eq!(second_result.unwrap_err(), TransportError::StaleChallenge);
        assert_eq!(third_result.unwrap_err(), TransportError::StaleChallenge);
    }

    #[test]
    fn operator_client_requires_operator_credential_and_uses_socket() {
        let peer =
            PeerCredential::operator("operator", b"test-peer-secret-32-bytes-long!!!!".to_vec());
        let service = ServiceListener::bind(
            ServiceConfig::loopback(peer.clone()),
            |role, r: HostedRequest| {
                assert_eq!(role, PeerRole::Operator);
                HostedResponse::new(r.request_id, "host-unavailable", b"evidence-only".to_vec())
            },
        )
        .unwrap();
        let addr = service.local_addr().unwrap();
        let thread = std::thread::spawn(move || service.serve_once());
        let operator = OperatorClient::new(addr, peer).unwrap();
        let response = operator
            .exchange_operator(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(response.outcome, "host-unavailable");
        assert_eq!(response.result, b"evidence-only");
        assert_eq!(thread.join().unwrap().unwrap(), ());
        assert_eq!(
            OperatorClient::new(addr, credential()).unwrap_err(),
            TransportError::AuthenticationFailed
        );
    }

    #[test]
    fn expired_deadline_and_cancellation_do_not_wait_for_the_peer() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(Duration::from_millis(200));
        });
        let client = AuthenticatedClient::new(endpoint, credential());
        assert_eq!(
            client
                .exchange(
                    request(),
                    Deadline::at(Instant::now()),
                    &CancellationToken::new()
                )
                .unwrap_err(),
            TransportError::DeadlineExceeded
        );
        let cancellation = CancellationToken::new();
        let cancelled_client = client.clone();
        let cancel_for_exchange = cancellation.clone();
        let exchange = std::thread::spawn(move || {
            cancelled_client.exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &cancel_for_exchange,
            )
        });
        std::thread::sleep(Duration::from_millis(20));
        cancellation.cancel();
        assert_eq!(
            exchange.join().unwrap().unwrap_err(),
            TransportError::Cancelled
        );
        server.join().unwrap();
    }

    fn wait_for_active_connections<H: ServiceHandler>(
        service: &ServiceListener<H>,
        expected: usize,
    ) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if service.active_connections() == expected {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!(
            "timed out waiting for active_connections == {expected}, observed {}",
            service.active_connections()
        );
    }

    #[test]
    fn serve_until_does_not_block_on_idle_unauthenticated_peer() {
        let peer = credential();
        let service = Arc::new(
            ServiceListener::bind(
                ServiceConfig::loopback(peer.clone()),
                |_, r: HostedRequest| HostedResponse::accepted(r.request_id, r.payload),
            )
            .unwrap(),
        );
        let addr = service.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_service = Arc::clone(&service);
        let server_cancel = cancel.clone();
        let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

        let idle_peer = TcpStream::connect(addr).unwrap();
        wait_for_active_connections(&service, 1);

        let started = Instant::now();
        let client = AuthenticatedClient::new(addr, peer);
        let response = client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(response.outcome, "host-accepted");
        assert!(
            started.elapsed() < Duration::from_millis(1_500),
            "legitimate client was stalled by idle peer: {:?}",
            started.elapsed()
        );

        cancel.cancel();
        server.join().unwrap().unwrap();
        assert_eq!(service.active_connections(), 0);
        drop(idle_peer);
    }

    #[test]
    fn serve_until_enforces_bounded_concurrency_limit() {
        let peer = credential();
        let service = Arc::new(
            ServiceListener::bind(
                ServiceConfig::loopback(peer.clone()),
                |_, r: HostedRequest| HostedResponse::accepted(r.request_id, r.payload),
            )
            .unwrap()
            .with_max_concurrent_connections(2),
        );
        let addr = service.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_service = Arc::clone(&service);
        let server_cancel = cancel.clone();
        let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

        let idle_one = TcpStream::connect(addr).unwrap();
        let idle_two = TcpStream::connect(addr).unwrap();
        wait_for_active_connections(&service, 2);

        // A third connection exceeds the cap and is rejected promptly without spawning a worker.
        let started = Instant::now();
        let client = AuthenticatedClient::new(addr, peer.clone());
        let rejected = client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert!(
            matches!(rejected, TransportError::Io(_)),
            "expected immediate socket rejection when at capacity, got {rejected:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "excess connection was not rejected promptly: {:?}",
            started.elapsed()
        );
        assert_eq!(service.active_connections(), 2);

        // Closing one idle peer frees a permit so a legitimate client succeeds.
        drop(idle_one);
        wait_for_active_connections(&service, 1);
        let response = client
            .exchange(
                request(),
                Deadline::after(Duration::from_secs(2)),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(response.outcome, "host-accepted");

        cancel.cancel();
        server.join().unwrap().unwrap();
        assert_eq!(service.active_connections(), 0);
        drop(idle_two);
    }

    #[test]
    fn serve_until_cancellation_interrupts_stalled_connections() {
        let peer = credential();
        let service = Arc::new(
            ServiceListener::bind(ServiceConfig::loopback(peer), |_, r: HostedRequest| {
                HostedResponse::accepted(r.request_id, r.payload)
            })
            .unwrap(),
        );
        let addr = service.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_service = Arc::clone(&service);
        let server_cancel = cancel.clone();
        let server = std::thread::spawn(move || server_service.serve_until(&server_cancel));

        // Hold an idle connection (stalled in hello read_frame) and a post-hello connection
        // (stalled in auth read_frame).
        let idle_peer = TcpStream::connect(addr).unwrap();
        let (stalled_auth, _, _) = raw_start(addr, &request());
        wait_for_active_connections(&service, 2);

        let started = Instant::now();
        cancel.cancel();
        server.join().unwrap().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "cancellation took too long to interrupt stalled sessions: {:?}",
            started.elapsed()
        );
        assert_eq!(service.active_connections(), 0);
        drop(idle_peer);
        drop(stalled_auth);
    }
}

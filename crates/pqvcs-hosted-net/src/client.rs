use std::collections::VecDeque;
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::accept_poll::CancellationToken;
use crate::framing::{
    descriptor_from_bytes, encode_auth_frame_bytes, encode_hello_v1_bytes, encode_hello_v2,
    sign_auth_request,
};
use crate::protocol::{
    Deadline, HostedRequest, HostedResponse, PeerCredential, PeerRole, TransportError,
};
use crate::wire_codec::{
    decode_auth_response_or_error, decode_challenge_or_error, io_error, now_ms, random_id,
    read_frame, read_frame_classified, write_frame, write_frame_classified,
};
use crate::{
    HelloVersion, DEFAULT_CLIENT_IDLE_TTL, DEFAULT_CLIENT_MAX_AGE, DEFAULT_CLIENT_MAX_IDLE,
    DEFAULT_SERVER_IDLE_TIMEOUT, DEFAULT_SERVER_MAX_LIFETIME, DEFAULT_SERVER_MAX_REQUESTS,
    IO_POLL_INTERVAL,
};

/// Server-side keep-alive bounds enforced on every persistent framed stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeepAliveConfig {
    /// Maximum idle time waiting between requests on an open connection.
    pub idle_timeout: Duration,
    /// Maximum number of requests served on a single connection.
    pub max_requests: usize,
    /// Maximum total lifetime of a single connection from accept to close.
    pub max_lifetime: Duration,
}

impl Default for KeepAliveConfig {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_SERVER_IDLE_TIMEOUT,
            max_requests: DEFAULT_SERVER_MAX_REQUESTS,
            max_lifetime: DEFAULT_SERVER_MAX_LIFETIME,
        }
    }
}

impl KeepAliveConfig {
    /// Single-request mode used by `serve_once` so one-shot callers exit immediately.
    pub(crate) const fn single_request() -> Self {
        Self {
            idle_timeout: Duration::ZERO,
            max_requests: 1,
            max_lifetime: DEFAULT_SERVER_MAX_LIFETIME,
        }
    }
}

/// Client-side bounded idle connection pool settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientPoolConfig {
    /// Maximum number of idle connections retained in the pool.
    pub max_idle: usize,
    /// Maximum idle duration before a pooled connection is discarded.
    pub idle_ttl: Duration,
    /// Maximum total age of a pooled connection before it is retired.
    pub max_age: Duration,
}

impl Default for ClientPoolConfig {
    fn default() -> Self {
        Self {
            max_idle: DEFAULT_CLIENT_MAX_IDLE,
            idle_ttl: DEFAULT_CLIENT_IDLE_TTL,
            max_age: DEFAULT_CLIENT_MAX_AGE,
        }
    }
}

impl ClientPoolConfig {
    /// Disables connection pooling so every RPC opens a fresh connection.
    pub const fn disabled() -> Self {
        Self {
            max_idle: 0,
            idle_ttl: Duration::ZERO,
            max_age: Duration::ZERO,
        }
    }
}

/// A pooled client connection together with its creation and last-use timestamps.
pub struct PooledEntry<T> {
    /// Underlying pooled connection.
    pub conn: T,
    pub(crate) created_at: Instant,
    pub(crate) last_used: Instant,
}

impl<T> PooledEntry<T> {
    /// Wraps a newly established connection with `now` as both creation and last-use time.
    pub fn new(conn: T, now: Instant) -> Self {
        Self {
            conn,
            created_at: now,
            last_used: now,
        }
    }

    fn is_expired(&self, config: ClientPoolConfig, now: Instant) -> bool {
        now.saturating_duration_since(self.last_used) >= config.idle_ttl
            || now.saturating_duration_since(self.created_at) >= config.max_age
    }
}

/// Bounded LIFO idle connection pool with idle TTL and max-age eviction.
pub struct ConnectionPool<T> {
    config: ClientPoolConfig,
    idle: VecDeque<PooledEntry<T>>,
}

impl<T> fmt::Debug for ConnectionPool<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionPool")
            .field("config", &self.config)
            .field("idle_len", &self.idle.len())
            .finish()
    }
}

impl<T> ConnectionPool<T> {
    /// Creates a new bounded idle connection pool using `config`.
    pub fn new(config: ClientPoolConfig) -> Self {
        Self {
            config,
            idle: VecDeque::with_capacity(config.max_idle.min(16)),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        let config = self.config;
        self.idle.retain(|entry| !entry.is_expired(config, now));
    }

    /// Checks out the most recently used non-expired connection, if any.
    pub fn checkout(&mut self, now: Instant) -> Option<PooledEntry<T>> {
        if self.config.max_idle == 0 {
            self.idle.clear();
            return None;
        }
        self.prune_expired(now);
        // Prefer the most recently used stream (LIFO) to minimize stale hits.
        self.idle.pop_back()
    }

    /// Returns a reusable connection to the pool unless it has exceeded `max_age`.
    pub fn checkin(&mut self, mut entry: PooledEntry<T>, now: Instant) {
        if self.config.max_idle == 0 {
            return;
        }
        self.prune_expired(now);
        if now.saturating_duration_since(entry.created_at) >= self.config.max_age {
            return;
        }
        entry.last_used = now;
        while self.idle.len() >= self.config.max_idle {
            self.idle.pop_front();
        }
        self.idle.push_back(entry);
    }

    #[cfg(test)]
    pub(crate) fn idle_len(&self) -> usize {
        self.idle.len()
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
    pool: Arc<Mutex<ConnectionPool<TcpStream>>>,
    hello_version: HelloVersion,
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
            pool: Arc::new(Mutex::new(ConnectionPool::new(ClientPoolConfig::default()))),
            hello_version: HelloVersion::default(),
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
            pool: Arc::new(Mutex::new(ConnectionPool::new(ClientPoolConfig::default()))),
            hello_version: HelloVersion::default(),
        }
    }
    /// Overrides the client-side idle connection pool bounds.
    pub fn with_pool_config(mut self, config: ClientPoolConfig) -> Self {
        self.pool = Arc::new(Mutex::new(ConnectionPool::new(config)));
        self
    }
    /// Overrides the wire protocol version used for the initial `HELLO` frame.
    pub fn with_hello_version(mut self, version: HelloVersion) -> Self {
        self.hello_version = version;
        self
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

    fn connect_fresh(&self, deadline: Deadline) -> Result<PooledEntry<TcpStream>, TransportError> {
        let stream =
            TcpStream::connect_timeout(&self.endpoint, deadline.remaining()?).map_err(io_error)?;
        let _ = stream.set_nodelay(true);
        stream
            .set_read_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        stream
            .set_write_timeout(Some(IO_POLL_INTERVAL))
            .map_err(io_error)?;
        Ok(PooledEntry::new(stream, Instant::now()))
    }

    fn checkout(&self) -> Option<PooledEntry<TcpStream>> {
        self.pool
            .lock()
            .ok()
            .and_then(|mut pool| pool.checkout(Instant::now()))
    }

    fn checkin(&self, entry: PooledEntry<TcpStream>) {
        if let Ok(mut pool) = self.pool.lock() {
            pool.checkin(entry, Instant::now());
        }
    }

    #[cfg(test)]
    pub(crate) fn idle_pool_len(&self) -> usize {
        self.pool.lock().map(|pool| pool.idle_len()).unwrap_or(0)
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
        let request_bytes = request.encode()?;
        let request_descriptor = descriptor_from_bytes(&request_bytes);

        if let Some(mut pooled) = self.checkout() {
            match client_framed_exchange_retryable(
                &mut pooled.conn,
                &self.credential,
                &self.service_identity,
                &request,
                &request_bytes,
                request_descriptor,
                self.hello_version,
                deadline,
                cancel,
            ) {
                Ok(response) => {
                    if !cancel.is_cancelled() && deadline.remaining().is_ok() {
                        self.checkin(pooled);
                    }
                    return Ok(response);
                }
                Err(ExchangeFailure::RetryablePreRequest(_)) => {
                    // Discard the stale pooled connection and retry once on a fresh socket.
                    drop(pooled);
                }
                Err(ExchangeFailure::Fatal(error)) => {
                    drop(pooled);
                    return Err(error);
                }
            }
        }

        let mut fresh = self.connect_fresh(deadline)?;
        match client_framed_exchange_retryable(
            &mut fresh.conn,
            &self.credential,
            &self.service_identity,
            &request,
            &request_bytes,
            request_descriptor,
            self.hello_version,
            deadline,
            cancel,
        ) {
            Ok(response) => {
                if !cancel.is_cancelled() && deadline.remaining().is_ok() {
                    self.checkin(fresh);
                }
                Ok(response)
            }
            Err(error) => {
                drop(fresh);
                Err(error.into_transport_error())
            }
        }
    }
}

pub(crate) enum ExchangeFailure {
    /// Stale-connection EOF/reset while sending `HELLO_TAG` or reading
    /// `CHALLENGE_TAG` (before `REQUEST_TAG` was written). Safe to retry once.
    RetryablePreRequest(TransportError),
    /// Non-retryable error (protocol/auth/scope/deadline/cancel/post-request I/O).
    Fatal(TransportError),
}

impl ExchangeFailure {
    pub(crate) fn into_transport_error(self) -> TransportError {
        match self {
            Self::RetryablePreRequest(error) | Self::Fatal(error) => error,
        }
    }
}

/// Performs the canonical hello/challenge/authenticated-frame exchange over any
/// established readable and writable stream, classifying pre-`REQUEST_TAG`
/// stale-connection EOF/reset errors so pooled clients may safely retry once.
#[allow(clippy::too_many_arguments)]
pub(crate) fn client_framed_exchange_retryable<S: Read + Write>(
    stream: &mut S,
    credential: &PeerCredential,
    expected_service_identity: &str,
    request: &HostedRequest,
    request_bytes: &[u8],
    request_descriptor: [u8; 48],
    hello_version: HelloVersion,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<HostedResponse, ExchangeFailure> {
    let hello = match hello_version {
        HelloVersion::V2 => {
            encode_hello_v2(&credential.identity, &request.scope, request_descriptor)
        }
        HelloVersion::V1 => {
            encode_hello_v1_bytes(&credential.identity, request_bytes, request_descriptor)
        }
    }
    .map_err(ExchangeFailure::Fatal)?;
    if let Err(err) = write_frame_classified(stream, &hello, deadline, cancel) {
        return Err(err.into_pre_request_failure());
    }
    let challenge = match read_frame_classified(stream, deadline, cancel) {
        Ok(frame) => frame,
        Err(err) => return Err(err.into_pre_request_failure()),
    };
    let (service_identity, token, session, expires_ms) =
        decode_challenge_or_error(&challenge).map_err(ExchangeFailure::Fatal)?;
    if service_identity != expected_service_identity {
        return Err(ExchangeFailure::Fatal(TransportError::AuthenticationFailed));
    }
    if expires_ms <= now_ms() {
        return Err(ExchangeFailure::Fatal(TransportError::StaleChallenge));
    }
    let nonce = random_id().map_err(ExchangeFailure::Fatal)?;
    let signature = sign_auth_request(&credential.secret, request_bytes, token, nonce, session);
    let frame = encode_auth_frame_bytes(request_bytes, token, nonce, &signature)
        .map_err(ExchangeFailure::Fatal)?;
    // Once REQUEST_TAG is written, never retry on a fresh connection.
    write_frame(stream, &frame, deadline, cancel).map_err(ExchangeFailure::Fatal)?;
    let response = read_frame(stream, deadline, cancel).map_err(ExchangeFailure::Fatal)?;
    let response = decode_auth_response_or_error(
        &response,
        &credential.secret,
        token,
        session,
        request_descriptor,
    )
    .map_err(ExchangeFailure::Fatal)?;
    if response.request_id != request.request_id {
        return Err(ExchangeFailure::Fatal(TransportError::MalformedFrame(
            "response.requestID",
        )));
    }
    Ok(response)
}

/// Operator transport contract.
pub trait OperatorTransport: Sync {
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

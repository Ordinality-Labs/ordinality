use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::accept_poll::{serve_accept_loop_with_reactor, CancellationToken};
use crate::framing::{decode_hello, descriptor_from_bytes, sign_auth_request, sign_auth_response};
use crate::protocol::{
    Deadline, HostedRequest, PeerIdentityGuard, PeerRole, ServiceConfig, ServiceHandler,
    TransportError,
};
use crate::session::{
    configure_plain_socket, drive_plain_work_item, serve_framed_session, ExchangeStepOutcome,
    FramedSessionState,
};
use crate::tls;
use crate::wire_codec::{
    constant_time_eq, decode_auth_frame, encode_auth_response, encode_challenge, encode_error,
    io_error, now_ms, random_id, read_frame, read_resumed_keep_alive_frame, write_frame,
    KeepAliveFrame,
};
use crate::{
    KeepAliveConfig, DEFAULT_SERVER_MAX_IDLE_CONNECTIONS, MAX_ACTIVE_CHALLENGES,
    MAX_CHALLENGE_LIFETIME_MS, MAX_REDEEMED_NONCES,
};

pub(crate) struct ChallengeState {
    pub(crate) expires_ms: u64,
    pub(crate) identity: String,
    pub(crate) descriptor: [u8; 48],
    pub(crate) session: [u8; 16],
}

pub(crate) type RedeemedNonceKey = (String, [u8; 16]);
pub(crate) type AuthFrame<'a> = (HostedRequest, &'a [u8], [u8; 16], [u8; 16], &'a [u8]);

/// Bounded active-challenge table backed by a lookup map and a time-indexed
/// min-heap so expiry pruning pops only expired entries.
pub(crate) struct ChallengeTable {
    entries: BTreeMap<[u8; 16], ChallengeState>,
    pub(crate) expiry: BinaryHeap<Reverse<(u64, [u8; 16])>>,
}

impl ChallengeTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            expiry: BinaryHeap::new(),
        }
    }

    pub(crate) fn prune_expired(&mut self, now: u64) {
        while let Some(&Reverse((expires_ms, token))) = self.expiry.peek() {
            if expires_ms > now {
                break;
            }
            self.expiry.pop();
            if self
                .entries
                .get(&token)
                .is_some_and(|state| state.expires_ms == expires_ms && state.expires_ms <= now)
            {
                self.entries.remove(&token);
            }
        }
        if self.expiry.len() > MAX_ACTIVE_CHALLENGES.saturating_mul(2) {
            self.compact_expiry_heap();
        }
    }

    fn compact_expiry_heap(&mut self) {
        self.expiry = self
            .entries
            .iter()
            .map(|(&token, state)| Reverse((state.expires_ms, token)))
            .collect();
    }

    pub(crate) fn insert(
        &mut self,
        token: [u8; 16],
        state: ChallengeState,
        now: u64,
    ) -> Result<(), TransportError> {
        self.prune_expired(now);
        if self.entries.len() >= MAX_ACTIVE_CHALLENGES {
            return Err(TransportError::CapacityExceeded);
        }
        let expires_ms = state.expires_ms;
        self.entries.insert(token, state);
        self.expiry.push(Reverse((expires_ms, token)));
        Ok(())
    }

    pub(crate) fn get(&self, token: &[u8; 16]) -> Option<&ChallengeState> {
        self.entries.get(token)
    }

    pub(crate) fn remove(&mut self, token: &[u8; 16]) -> Option<ChallengeState> {
        self.entries.remove(token)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Bounded redeemed-nonce table backed by a lookup map and a time-indexed
/// min-heap so expiry pruning pops only expired entries.
pub(crate) struct NonceTable {
    entries: BTreeMap<RedeemedNonceKey, u64>,
    expiry: BinaryHeap<Reverse<(u64, RedeemedNonceKey)>>,
}

impl NonceTable {
    pub(crate) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            expiry: BinaryHeap::new(),
        }
    }

    pub(crate) fn prune_expired(&mut self, now: u64) {
        while let Some(Reverse((expires_ms, _))) = self.expiry.peek() {
            if *expires_ms > now {
                break;
            }
            if let Some(Reverse((exp, key))) = self.expiry.pop()
                && self
                    .entries
                    .get(&key)
                    .is_some_and(|&stored| stored == exp && stored <= now)
            {
                self.entries.remove(&key);
            }
        }
    }

    pub(crate) fn redeem(
        &mut self,
        key: RedeemedNonceKey,
        expires_ms: u64,
        now: u64,
    ) -> Result<(), TransportError> {
        self.prune_expired(now);
        if self.entries.contains_key(&key) {
            return Err(TransportError::StaleChallenge);
        }
        if self.entries.len() >= MAX_REDEEMED_NONCES {
            return Err(TransportError::CapacityExceeded);
        }
        self.entries.insert(key.clone(), expires_ms);
        self.expiry.push(Reverse((expires_ms, key)));
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

pub(crate) fn default_worker_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(2))
        .unwrap_or(8)
        .clamp(4, 32)
}

pub(crate) fn default_queue_capacity(worker_count: usize) -> usize {
    worker_count.saturating_mul(4).max(16)
}

/// A real TCP service listener.
pub struct ServiceListener<H> {
    listener: TcpListener,
    config: Arc<ServiceConfig>,
    handler: Arc<H>,
    challenges: Arc<Mutex<ChallengeTable>>,
    redeemed_nonces: Arc<Mutex<NonceTable>>,
    keep_alive: KeepAliveConfig,
    max_idle_connections: usize,
    accepted_connections: Arc<AtomicUsize>,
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
        tls::validate_service_peers(&config.service_identity, &config.peers)?;
        let listener = TcpListener::bind(config.bind).map_err(io_error)?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            handler: Arc::new(handler),
            challenges: Arc::new(Mutex::new(ChallengeTable::new())),
            redeemed_nonces: Arc::new(Mutex::new(NonceTable::new())),
            keep_alive: KeepAliveConfig::default(),
            max_idle_connections: DEFAULT_SERVER_MAX_IDLE_CONNECTIONS,
            accepted_connections: Arc::new(AtomicUsize::new(0)),
        })
    }
    /// Overrides the server-side keep-alive bounds for persistent connections.
    pub fn with_keep_alive(mut self, keep_alive: KeepAliveConfig) -> Self {
        self.keep_alive = keep_alive;
        self
    }
    /// Overrides the maximum number of idle keep-alive connections parked in the reactor.
    pub fn with_max_idle_connections(mut self, max_idle_connections: usize) -> Self {
        self.max_idle_connections = max_idle_connections;
        self
    }
    /// Number of TCP connections accepted by this listener.
    pub fn accepted_connections(&self) -> usize {
        self.accepted_connections.load(Ordering::SeqCst)
    }
    /// Actual bound address.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.listener.local_addr().map_err(io_error)
    }
    /// Accepts and serves one connection for a single request.
    pub fn serve_once(&self) -> Result<(), TransportError> {
        let (mut stream, _) = self.listener.accept().map_err(io_error)?;
        self.accepted_connections.fetch_add(1, Ordering::SeqCst);
        Self::serve_stream_with_cancel(
            &mut stream,
            &self.config,
            self.handler.as_ref(),
            &self.challenges,
            &self.redeemed_nonces,
            KeepAliveConfig::single_request(),
            &CancellationToken::new(),
        )
    }
    /// Runs until the supplied cancellation token is set.
    pub fn serve_until(&self, cancel: &CancellationToken) -> Result<(), TransportError> {
        let workers = default_worker_count();
        self.serve_until_with_pool(cancel, workers, default_queue_capacity(workers))
    }

    pub(crate) fn serve_until_with_pool(
        &self,
        cancel: &CancellationToken,
        worker_count: usize,
        queue_capacity: usize,
    ) -> Result<(), TransportError> {
        let config = Arc::clone(&self.config);
        let handler = Arc::clone(&self.handler);
        let challenges = Arc::clone(&self.challenges);
        let redeemed_nonces = Arc::clone(&self.redeemed_nonces);
        let keep_alive = self.keep_alive;
        let max_idle_connections = self.max_idle_connections;
        let accepted_connections = Arc::clone(&self.accepted_connections);
        serve_accept_loop_with_reactor(
            &self.listener,
            cancel,
            worker_count,
            queue_capacity,
            max_idle_connections,
            move |work, worker_cancel| {
                drive_plain_work_item(
                    work,
                    &accepted_connections,
                    &config,
                    handler.as_ref(),
                    &challenges,
                    &redeemed_nonces,
                    keep_alive,
                    worker_cancel,
                )
            },
        )
    }

    fn serve_stream_with_cancel(
        stream: &mut TcpStream,
        config: &ServiceConfig,
        handler: &H,
        challenges: &Mutex<ChallengeTable>,
        redeemed_nonces: &Mutex<NonceTable>,
        keep_alive: KeepAliveConfig,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        configure_plain_socket(stream)?;
        serve_framed_session(
            stream,
            tls::PeerConfigSource::Static(config),
            handler,
            challenges,
            redeemed_nonces,
            None,
            keep_alive,
            cancel,
        )
    }
}

fn send_error<S: Write>(
    stream: &mut S,
    error: TransportError,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    let _ = write_frame(
        stream,
        &encode_error(error.clone()),
        Deadline::after(Duration::from_secs(5)),
        cancel,
    );
    Err(error)
}

/// Executes a single framed request/response exchange on an established stream.
#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_framed_request_step<S: Read + Write, H: ServiceHandler>(
    stream: &mut S,
    state: &mut FramedSessionState,
    config_source: &tls::PeerConfigSource<'_>,
    handler: &H,
    challenge_table: &Mutex<ChallengeTable>,
    nonce_table: &Mutex<NonceTable>,
    expected_peer: Option<(&str, PeerRole)>,
    cancel: &CancellationToken,
) -> Result<ExchangeStepOutcome, TransportError> {
    let hello = if state.served_requests() == 0 {
        read_frame(stream, Deadline::after(Duration::from_secs(5)), cancel)?
    } else {
        match read_resumed_keep_alive_frame(stream, cancel)? {
            KeepAliveFrame::Frame(frame) => frame,
            KeepAliveFrame::WouldBlock => return Ok(ExchangeStepOutcome::WouldBlock),
            KeepAliveFrame::Closed => return Ok(ExchangeStepOutcome::Closed),
        }
    };

    let (identity, hello_scope, request_descriptor) = decode_hello(&hello)?;
    let active_config = match config_source.resolve() {
        Ok(active) => active,
        Err(error) => return send_error_step(stream, error, cancel),
    };
    let config = active_config.config();
    let Some(peer) = active_config.peer(&identity) else {
        return send_error_step(stream, TransportError::AuthenticationFailed, cancel);
    };
    if let Some((expected_identity, expected_role)) = expected_peer
        && (identity != expected_identity || peer.role != expected_role)
    {
        return send_error_step(stream, TransportError::AuthenticationFailed, cancel);
    }
    if !peer.scopes.is_empty() && !peer.scopes.contains(&hello_scope) {
        return send_error_step(stream, TransportError::ScopeDenied, cancel);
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
    };
    {
        let mut challenges = challenge_table
            .lock()
            .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
        challenges.insert(token, challenge, now)?;
    }
    write_frame(
        stream,
        &encode_challenge(&config.service_identity, token, session, expires_ms)?,
        Deadline::after(Duration::from_secs(5)),
        cancel,
    )?;
    let frame = read_frame(stream, Deadline::after(Duration::from_secs(30)), cancel)?;
    let (request, request_bytes, token, nonce, signature) = decode_auth_frame(&frame)?;

    // Look up the challenge under a brief in-memory lock with no I/O or crypto.
    let lookup_result = {
        let state = challenge_table
            .lock()
            .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
        match state.get(&token) {
            Some(challenge)
                if challenge.expires_ms > now_ms()
                    && challenge.identity == identity
                    && challenge.descriptor == request_descriptor =>
            {
                Ok((challenge.descriptor, challenge.session))
            }
            _ => Err(TransportError::StaleChallenge),
        }
    };
    let (challenge_descriptor, challenge_session) = match lookup_result {
        Ok(values) => values,
        Err(error) => return send_error_step(stream, error, cancel),
    };

    // Perform request hashing, HMAC verification, and scope checks outside all locks.
    if descriptor_from_bytes(request_bytes) != challenge_descriptor {
        return send_error_step(stream, TransportError::AuthenticationFailed, cancel);
    }
    let expected = sign_auth_request(&peer.secret, request_bytes, token, nonce, challenge_session);
    if !constant_time_eq(signature, &expected) {
        return send_error_step(stream, TransportError::AuthenticationFailed, cancel);
    }
    if !peer.scopes.is_empty() && !peer.scopes.contains(&request.scope) {
        return send_error_step(stream, TransportError::ScopeDenied, cancel);
    }
    if request.scope != hello_scope {
        return send_error_step(stream, TransportError::AuthenticationFailed, cancel);
    }

    // Re-verify single-use challenge state and record the redeemed nonce in a
    // short, in-memory critical section with no socket I/O.
    let redeem_result = {
        let mut state = challenge_table
            .lock()
            .map_err(|_| TransportError::Rejected("challenge lock poisoned".into()))?;
        let now = now_ms();
        let valid_expires_ms = match state.get(&token) {
            Some(challenge)
                if challenge.expires_ms > now
                    && challenge.identity == identity
                    && challenge.descriptor == request_descriptor
                    && challenge.session == challenge_session =>
            {
                Some(challenge.expires_ms)
            }
            _ => None,
        };
        match valid_expires_ms {
            None => Err(TransportError::StaleChallenge),
            Some(expires_ms) => {
                let mut nonces = nonce_table
                    .lock()
                    .map_err(|_| TransportError::Rejected("nonce lock poisoned".into()))?;
                let nonce_key = (identity.clone(), nonce);
                match nonces.redeem(nonce_key, expires_ms, now) {
                    Ok(()) => {
                        state.remove(&token);
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
        }
    };
    if let Err(error) = redeem_result {
        return send_error_step(stream, error, cancel);
    }

    if let Err(error) = config_source.verify_active() {
        return send_error_step(stream, error, cancel);
    }
    let handled = {
        let _peer_guard = PeerIdentityGuard::enter(identity.clone());
        handler.handle_authenticated(peer.role, &identity, request)
    };
    let response = match handled {
        Ok(response) => response,
        Err(error) => return send_error_step(stream, error, cancel),
    };
    let response_bytes = response.encode()?;
    let signature = sign_auth_response(
        &peer.secret,
        &response_bytes,
        token,
        challenge_session,
        request_descriptor,
    )?;
    write_frame(
        stream,
        &encode_auth_response(&response_bytes, token, challenge_session, &signature)?,
        Deadline::after(Duration::from_secs(30)),
        cancel,
    )?;
    state.record_served();
    Ok(ExchangeStepOutcome::Served)
}

fn send_error_step<S: Write>(
    stream: &mut S,
    error: TransportError,
    cancel: &CancellationToken,
) -> Result<ExchangeStepOutcome, TransportError> {
    send_error(stream, error, cancel).map(|()| ExchangeStepOutcome::Closed)
}

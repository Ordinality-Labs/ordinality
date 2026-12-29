//! Parked TLS 1.3 keep-alive session state and reactor driver.

use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use super::verifier::{PeerConfigSource, SharedTlsPeers};
use super::{
    configure_socket, graceful_reject_server, io_err, map_alert_error, map_alert_step,
    map_alert_unit, verify_leaf, verify_negotiated, EndpointLog, EndpointRecord, TlsConn, TlsPhase,
    TransportEnd,
};
use crate::{
    serve_framed_request_step, serve_framed_session, CancellationToken, ChallengeTable, Deadline,
    ExchangeStepOutcome, FramedSessionState, KeepAliveConfig, NonceTable, ParkedSession, PeerRole,
    ServiceHandler, TransportError, WorkerOutcome,
};

#[allow(clippy::too_many_arguments)]
pub(super) fn serve_tls_stream_with_cancel<H: ServiceHandler>(
    mut stream: TcpStream,
    server_config: &Arc<ServerConfig>,
    peers: &SharedTlsPeers,
    handler: &H,
    challenges: &Mutex<ChallengeTable>,
    redeemed_nonces: &Mutex<NonceTable>,
    observations: &EndpointLog,
    keep_alive: KeepAliveConfig,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    let mut record = observations
        .is_enabled()
        .then(|| EndpointRecord::new(TransportEnd::Server));
    let result = serve_tls_stream_inner(
        &mut stream,
        server_config,
        peers,
        handler,
        challenges,
        redeemed_nonces,
        keep_alive,
        cancel,
        record.as_mut(),
    );
    if let Err(error) = &result {
        record_server_error(observations, record, error);
    } else if let Some(record) = record {
        observations.push(record);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn serve_tls_stream_inner<H: ServiceHandler>(
    stream: &mut TcpStream,
    server_config: &Arc<ServerConfig>,
    peers: &SharedTlsPeers,
    handler: &H,
    challenges: &Mutex<ChallengeTable>,
    redeemed_nonces: &Mutex<NonceTable>,
    keep_alive: KeepAliveConfig,
    cancel: &CancellationToken,
    mut record: Option<&mut EndpointRecord>,
) -> Result<(), TransportError> {
    configure_socket(stream)?;
    let mut conn = ServerConnection::new(Arc::clone(server_config))
        .map_err(|_| TransportError::AuthenticationFailed)?;
    let verified = (|| -> Result<(String, PeerRole, [u8; 48]), TransportError> {
        conn.complete_io_bounded(stream, Deadline::after(Duration::from_secs(15)), cancel)
            .inspect_err(|_| {
                if let Some(rec) = record.as_deref_mut() {
                    rec.failure_phase = Some(TlsPhase::Handshake);
                }
            })?;
        verify_negotiated(&conn, record.as_deref_mut()).inspect_err(|_| {
            if let Some(rec) = record.as_deref_mut() {
                rec.failure_phase = Some(TlsPhase::Handshake);
            }
        })?;
        let snapshot = peers.load()?;
        let (identity, role, digest) =
            verify_leaf(&conn, &snapshot.digest_index, None, record.as_deref_mut()).inspect_err(
                |_| {
                    if let Some(rec) = record.as_deref_mut() {
                        rec.failure_phase = Some(TlsPhase::PeerVerification);
                    }
                },
            )?;
        Ok((identity, role, digest))
    })();
    let (tls_identity, tls_role, leaf_digest) = match verified {
        Ok(peer) => peer,
        Err(error) => {
            graceful_reject_server(&mut conn, stream, cancel);
            return Err(error);
        }
    };
    let mut framed = StreamOwned::new(conn, stream.try_clone().map_err(io_err)?);
    map_alert_unit(serve_framed_session(
        &mut framed,
        PeerConfigSource::Shared(peers, leaf_digest),
        handler,
        challenges,
        redeemed_nonces,
        Some((tls_identity.as_str(), tls_role)),
        keep_alive,
        cancel,
    ))
}

pub(super) fn server_failure_detail(error: &TransportError) -> &'static str {
    match error {
        TransportError::DeadlineExceeded => "deadline",
        TransportError::AuthenticationFailed => "authentication",
        TransportError::StaleChallenge => "stale-challenge",
        TransportError::ScopeDenied => "scope-denied",
        TransportError::FrameTooLarge => "frame-too-large",
        TransportError::MalformedFrame(_) => "malformed-frame",
        TransportError::UnknownFrame => "unknown-frame",
        _ => "io-or-rejected",
    }
}

pub(super) fn record_server_error(
    observations: &EndpointLog,
    record: Option<EndpointRecord>,
    error: &TransportError,
) {
    if let Some(mut record) = record {
        if record.failure_phase.is_none() {
            let phase = if record.reached == TlsPhase::PeerVerification {
                TlsPhase::FrameExchange
            } else {
                record.reached
            };
            record = record.fail(phase, server_failure_detail(error));
        }
        observations.push(record);
    }
}

enum BufferedTlsState {
    PlaintextReady,
    PeerClosed,
    Error(TransportError),
    Empty,
}

/// Established TLS 1.3 session preserved across idle waits in the reactor.
pub(super) struct TlsSession {
    pub(super) framed: StreamOwned<ServerConnection, TcpStream>,
    tls_identity: String,
    tls_role: PeerRole,
    leaf_digest: [u8; 48],
    state: FramedSessionState,
    observations: EndpointLog,
    record: Option<EndpointRecord>,
}

impl TlsSession {
    fn check_buffered_plaintext(&mut self) -> BufferedTlsState {
        match self.framed.conn.process_new_packets() {
            Ok(io_state) => {
                if io_state.plaintext_bytes_to_read() > 0 {
                    BufferedTlsState::PlaintextReady
                } else if io_state.peer_has_closed() {
                    BufferedTlsState::PeerClosed
                } else {
                    BufferedTlsState::Empty
                }
            }
            Err(err) => {
                BufferedTlsState::Error(map_alert_error(TransportError::Io(err.to_string())))
            }
        }
    }

    pub(super) fn finish_ok(mut self) {
        if let Some(record) = self.record.take() {
            self.observations.push(record);
        }
        let _ = self.framed.get_ref().shutdown(std::net::Shutdown::Both);
        drop(self);
    }

    fn finish_err(mut self, error: &TransportError) {
        record_server_error(&self.observations, self.record.take(), error);
        let _ = self.framed.get_ref().shutdown(std::net::Shutdown::Both);
        drop(self);
    }
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        if let Some(record) = self.record.take() {
            self.observations.push(record);
        }
    }
}

impl ParkedSession for TlsSession {
    fn tcp_stream(&self) -> &TcpStream {
        self.framed.get_ref()
    }

    fn close_clean(self) {
        self.finish_ok();
    }
}

pub(super) fn establish_tls_session(
    mut stream: TcpStream,
    server_config: &Arc<ServerConfig>,
    peers: &SharedTlsPeers,
    observations: &EndpointLog,
    keep_alive: KeepAliveConfig,
    cancel: &CancellationToken,
) -> Option<TlsSession> {
    let mut record = observations
        .is_enabled()
        .then(|| EndpointRecord::new(TransportEnd::Server));
    if let Err(error) = configure_socket(&stream) {
        record_server_error(observations, record, &error);
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return None;
    }
    let mut conn = match ServerConnection::new(Arc::clone(server_config)) {
        Ok(conn) => conn,
        Err(_) => {
            record_server_error(observations, record, &TransportError::AuthenticationFailed);
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return None;
        }
    };
    let verified = (|| -> Result<(String, PeerRole, [u8; 48]), TransportError> {
        conn.complete_io_bounded(
            &mut stream,
            Deadline::after(Duration::from_secs(15)),
            cancel,
        )
        .inspect_err(|_| {
            if let Some(rec) = record.as_mut() {
                rec.failure_phase = Some(TlsPhase::Handshake);
            }
        })?;
        verify_negotiated(&conn, record.as_mut()).inspect_err(|_| {
            if let Some(rec) = record.as_mut() {
                rec.failure_phase = Some(TlsPhase::Handshake);
            }
        })?;
        let snapshot = peers.load()?;
        let (identity, role, digest) =
            verify_leaf(&conn, &snapshot.digest_index, None, record.as_mut()).inspect_err(
                |_| {
                    if let Some(rec) = record.as_mut() {
                        rec.failure_phase = Some(TlsPhase::PeerVerification);
                    }
                },
            )?;
        Ok((identity, role, digest))
    })();
    let (tls_identity, tls_role, leaf_digest) = match verified {
        Ok(peer) => peer,
        Err(error) => {
            graceful_reject_server(&mut conn, &mut stream, cancel);
            record_server_error(observations, record, &error);
            return None;
        }
    };
    Some(TlsSession {
        framed: StreamOwned::new(conn, stream),
        tls_identity,
        tls_role,
        leaf_digest,
        state: FramedSessionState::new(keep_alive),
        observations: observations.clone(),
        record,
    })
}

pub(super) fn drive_tls_session<H: ServiceHandler>(
    mut session: TlsSession,
    mut current_deadline: Option<Instant>,
    peers: &SharedTlsPeers,
    handler: &H,
    challenges: &Mutex<ChallengeTable>,
    redeemed_nonces: &Mutex<NonceTable>,
    cancel: &CancellationToken,
) -> WorkerOutcome<TlsSession> {
    let config_source = PeerConfigSource::Shared(peers, session.leaf_digest);
    loop {
        let step = map_alert_step(serve_framed_request_step(
            &mut session.framed,
            &mut session.state,
            &config_source,
            handler,
            challenges,
            redeemed_nonces,
            Some((session.tls_identity.as_str(), session.tls_role)),
            cancel,
        ));
        match step {
            Ok(ExchangeStepOutcome::Served) => {
                if cancel.is_cancelled() {
                    session.finish_ok();
                    return WorkerOutcome::Done;
                }
                let Some(next_deadline) = session.state.next_idle_deadline(Instant::now()) else {
                    session.finish_ok();
                    return WorkerOutcome::Done;
                };
                match session.check_buffered_plaintext() {
                    BufferedTlsState::PlaintextReady => {
                        current_deadline = Some(next_deadline);
                        continue;
                    }
                    BufferedTlsState::PeerClosed => {
                        session.finish_ok();
                        return WorkerOutcome::Done;
                    }
                    BufferedTlsState::Error(error) => {
                        session.finish_err(&error);
                        return WorkerOutcome::Done;
                    }
                    BufferedTlsState::Empty => {
                        return WorkerOutcome::Park {
                            session,
                            deadline: next_deadline,
                        };
                    }
                }
            }
            Ok(ExchangeStepOutcome::WouldBlock) => {
                if !cancel.is_cancelled()
                    && let Some(deadline) = current_deadline
                    && Instant::now() < deadline
                {
                    return WorkerOutcome::Park { session, deadline };
                }
                session.finish_ok();
                return WorkerOutcome::Done;
            }
            Ok(ExchangeStepOutcome::Closed) => {
                session.finish_ok();
                return WorkerOutcome::Done;
            }
            Err(error) => {
                session.finish_err(&error);
                return WorkerOutcome::Done;
            }
        }
    }
}

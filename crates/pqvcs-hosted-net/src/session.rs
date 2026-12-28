//! Explicit per-connection keep-alive session state and plain TCP parked session.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use crate::{
    io_error, serve_framed_request_step, tls, CancellationToken, ChallengeTable, KeepAliveConfig,
    NonceTable, ParkedSession, PeerRole, ServiceConfig, ServiceHandler, TransportError, WorkItem,
    WorkerOutcome, IO_POLL_INTERVAL,
};

#[allow(clippy::too_many_arguments)]
pub(crate) fn serve_framed_session<S: Read + Write, H: ServiceHandler>(
    stream: &mut S,
    config_source: tls::PeerConfigSource<'_>,
    handler: &H,
    challenge_table: &Mutex<ChallengeTable>,
    nonce_table: &Mutex<NonceTable>,
    expected_peer: Option<(&str, PeerRole)>,
    keep_alive: KeepAliveConfig,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    let mut state = FramedSessionState::new(keep_alive);
    let mut idle_deadline: Option<Instant> = None;

    loop {
        if state.served_requests() > 0 {
            if cancel.is_cancelled() {
                return Ok(());
            }
            let now = Instant::now();
            match idle_deadline {
                Some(dl) if dl <= now => return Ok(()),
                Some(_) => {}
                None => match state.next_idle_deadline(now) {
                    Some(dl) => idle_deadline = Some(dl),
                    None => return Ok(()),
                },
            }
        }
        match serve_framed_request_step(
            stream,
            &mut state,
            &config_source,
            handler,
            challenge_table,
            nonce_table,
            expected_peer,
            cancel,
        )? {
            ExchangeStepOutcome::Served => {
                idle_deadline = None;
                if state.next_idle_deadline(Instant::now()).is_none() {
                    return Ok(());
                }
            }
            ExchangeStepOutcome::WouldBlock => {}
            ExchangeStepOutcome::Closed => return Ok(()),
        }
    }
}

/// Explicit per-connection keep-alive state preserved across parked idle waits.
pub(crate) struct FramedSessionState {
    connection_started: Instant,
    served_requests: usize,
    keep_alive: KeepAliveConfig,
}

impl FramedSessionState {
    pub(crate) fn new(keep_alive: KeepAliveConfig) -> Self {
        Self {
            connection_started: Instant::now(),
            served_requests: 0,
            keep_alive,
        }
    }

    pub(crate) fn served_requests(&self) -> usize {
        self.served_requests
    }

    pub(crate) fn next_idle_deadline(&self, now: Instant) -> Option<Instant> {
        let max_requests = self.keep_alive.max_requests.max(1);
        if self.served_requests >= max_requests || self.keep_alive.idle_timeout.is_zero() {
            return None;
        }
        let lifetime_deadline = self
            .connection_started
            .checked_add(self.keep_alive.max_lifetime)?;
        if lifetime_deadline <= now {
            return None;
        }
        let idle_deadline = now
            .checked_add(self.keep_alive.idle_timeout)
            .unwrap_or(lifetime_deadline);
        Some(idle_deadline.min(lifetime_deadline))
    }

    pub(crate) fn record_served(&mut self) {
        self.served_requests = self.served_requests.saturating_add(1);
    }
}

/// Result of executing one framed request step on a connection.
pub(crate) enum ExchangeStepOutcome {
    /// One request/response exchange completed.
    Served,
    /// No request byte was ready yet on a resumed keep-alive wait.
    WouldBlock,
    /// The peer closed cleanly or cancellation ended the idle wait.
    Closed,
}

pub(crate) fn configure_plain_socket(stream: &TcpStream) -> Result<(), TransportError> {
    stream.set_nonblocking(false).map_err(io_error)?;
    let _ = stream.set_nodelay(true);
    stream
        .set_read_timeout(Some(IO_POLL_INTERVAL))
        .map_err(io_error)?;
    stream
        .set_write_timeout(Some(IO_POLL_INTERVAL))
        .map_err(io_error)?;
    Ok(())
}

pub(crate) struct PlainSession {
    stream: TcpStream,
    state: FramedSessionState,
}

impl ParkedSession for PlainSession {
    fn tcp_stream(&self) -> &TcpStream {
        &self.stream
    }

    fn close_clean(self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        drop(self.stream);
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn drive_plain_work_item<H: ServiceHandler>(
    work: WorkItem<PlainSession>,
    accepted_connections: &AtomicUsize,
    config: &ServiceConfig,
    handler: &H,
    challenges: &Mutex<ChallengeTable>,
    redeemed_nonces: &Mutex<NonceTable>,
    keep_alive: KeepAliveConfig,
    cancel: &CancellationToken,
) -> WorkerOutcome<PlainSession> {
    let (mut session, current_deadline) = match work {
        WorkItem::New(stream) => {
            accepted_connections.fetch_add(1, Ordering::SeqCst);
            if configure_plain_socket(&stream).is_err() {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return WorkerOutcome::Done;
            }
            (
                PlainSession {
                    stream,
                    state: FramedSessionState::new(keep_alive),
                },
                None,
            )
        }
        WorkItem::Parked { session, deadline } => {
            #[cfg(not(unix))]
            if configure_plain_socket(&session.stream).is_err() {
                session.close_clean();
                return WorkerOutcome::Done;
            }
            (session, Some(deadline))
        }
    };
    let config_source = tls::PeerConfigSource::Static(config);
    match serve_framed_request_step(
        &mut session.stream,
        &mut session.state,
        &config_source,
        handler,
        challenges,
        redeemed_nonces,
        None,
        cancel,
    ) {
        Ok(ExchangeStepOutcome::Served) => {
            if !cancel.is_cancelled()
                && let Some(deadline) = session.state.next_idle_deadline(Instant::now())
            {
                return WorkerOutcome::Park { session, deadline };
            }
            session.close_clean();
            WorkerOutcome::Done
        }
        Ok(ExchangeStepOutcome::WouldBlock) => {
            if !cancel.is_cancelled()
                && let Some(deadline) = current_deadline
                && Instant::now() < deadline
            {
                return WorkerOutcome::Park { session, deadline };
            }
            session.close_clean();
            WorkerOutcome::Done
        }
        Ok(ExchangeStepOutcome::Closed) | Err(_) => {
            session.close_clean();
            WorkerOutcome::Done
        }
    }
}

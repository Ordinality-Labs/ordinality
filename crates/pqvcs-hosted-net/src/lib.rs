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

use std::time::Duration;

mod accept_poll;
mod client;
mod framing;
#[cfg(test)]
mod hello_v2_tests;
mod protocol;
mod server;
mod session;
pub mod tls;
mod wire_codec;

#[cfg(test)]
pub(crate) use crate::accept_poll::serve_accept_loop;
pub use crate::accept_poll::CancellationToken;
pub(crate) use crate::accept_poll::{
    serve_accept_loop_with_reactor, ParkedSession, WorkItem, WorkerOutcome,
};
pub(crate) use crate::client::{
    client_framed_exchange_retryable, ConnectionPool, ExchangeFailure, PooledEntry,
};
pub use crate::client::{
    AuthenticatedClient, ClientPoolConfig, HostedTransport, KeepAliveConfig, OperatorClient,
    OperatorTransport,
};
pub(crate) use crate::framing::descriptor_from_bytes;
#[cfg(test)]
pub(crate) use crate::protocol::PeerIdentityGuard;
pub(crate) use crate::protocol::OPERATIONS;
pub use crate::protocol::{
    current_peer_identity, Chunk, ChunkAssembler, Deadline, HostedRequest, HostedResponse,
    HostedScope, PeerCredential, PeerRole, ServiceConfig, ServiceHandler, TransportError,
};
#[cfg(test)]
pub(crate) use crate::server::ChallengeState;
pub use crate::server::ServiceListener;
pub(crate) use crate::server::{
    default_queue_capacity, default_worker_count, serve_framed_request_step, ChallengeTable,
    NonceTable,
};
pub(crate) use crate::session::{serve_framed_session, ExchangeStepOutcome, FramedSessionState};
#[cfg(test)]
pub(crate) use crate::wire_codec::{
    auth_material, decode_auth_frame, decode_auth_response_or_error, decode_challenge,
    decode_challenge_or_error, descriptor, encode_auth_frame, encode_auth_response,
    encode_challenge, encode_error, encode_hello, now_ms, random_id, read_frame, response_material,
    sign_bytes, write_frame,
};
pub(crate) use crate::wire_codec::{
    bounded, io_error, put_bytes, put_scope, read_ascii, read_scope, Reader,
};

/// Maximum encoded frame size, including the frame body but excluding the
/// four-byte socket length prefix.
pub const MAX_FRAME_BYTES: usize = 1_048_576;
/// Maximum application payload carried in one request or response.
pub const MAX_PAYLOAD_BYTES: usize = MAX_FRAME_BYTES - 256;
/// Maximum chunk bytes.
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
/// Exact request tag.
pub const REQUEST_TAG: &[u8] = b"pqvcs/hostedrequest/v1\0";
/// Exact response tag.
pub const RESPONSE_TAG: &[u8] = b"pqvcs/hostedresponse/v1\0";
const CHALLENGE_TAG: &[u8] = b"pqvcs/hostedchallenge/v1\0";
const HELLO_TAG: &[u8] = b"pqvcs/hostedhello/v1\0";
const CHUNK_TAG: &[u8] = b"pqvcs/hostedchunk/v1\0";
const SIGNATURE_TAG: &[u8] = b"pqvcs/hosted-auth/v1\0";
const ERROR_TAG: &[u8] = b"pqvcs/hostederror/v1\0";

/// Wire protocol version used for the initial `HELLO` frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HelloVersion {
    /// Legacy `pqvcs/hostedhello/v1\0` frame carrying the full encoded request.
    V1,
    /// Compact `pqvcs/hostedhello/v2\0` frame carrying only identity, scope, and digest.
    #[default]
    V2,
}
const ID_BYTES: usize = 16;
const DEFAULT_CHALLENGE_MS: u64 = 30_000;
const MAX_CHALLENGE_LIFETIME_MS: u64 = 60_000;
const MAX_ACTIVE_CHALLENGES: usize = 4_096;
const MAX_REDEEMED_NONCES: usize = 65_536;
pub(crate) const IO_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Default server-side idle timeout between keep-alive requests on one stream.
pub const DEFAULT_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default maximum number of requests served on one persistent connection.
pub const DEFAULT_SERVER_MAX_REQUESTS: usize = 256;
/// Default maximum total lifetime of one persistent server connection.
pub const DEFAULT_SERVER_MAX_LIFETIME: Duration = Duration::from_secs(60);
/// Default maximum number of idle keep-alive connections parked in the server reactor.
pub(crate) const DEFAULT_SERVER_MAX_IDLE_CONNECTIONS: usize = 256;
/// Default maximum number of idle connections retained per client pool.
pub const DEFAULT_CLIENT_MAX_IDLE: usize = 8;
/// Default client-side idle TTL for pooled connections (shorter than server idle timeout).
pub const DEFAULT_CLIENT_IDLE_TTL: Duration = Duration::from_secs(3);
/// Default maximum total age of a pooled client connection before retirement.
pub const DEFAULT_CLIENT_MAX_AGE: Duration = Duration::from_secs(45);

#[cfg(test)]
mod tests;

#[cfg(feature = "postgres")]
use std::fmt;
#[cfg(feature = "postgres")]
use std::io::{Read as _, Write as _};
#[cfg(feature = "postgres")]
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(feature = "postgres")]
use std::time::Duration;

#[cfg(feature = "postgres")]
use native_tls::{Certificate, Protocol, TlsConnector};
#[cfg(feature = "postgres")]
use postgres::Config as PgConfig;
#[cfg(feature = "postgres")]
use pqvcs_server_error::StorageFailure;
#[cfg(feature = "postgres")]
use pqvcs_server_foundation::storage::DEFAULT_MAX_OBJECT_BYTES;
#[cfg(feature = "postgres")]
use pqvcs_wire::sha384;

#[cfg(feature = "postgres")]
use crate::pool::{
    DEFAULT_POOL_CHECKOUT_TIMEOUT, DEFAULT_POOL_IDLE_TIMEOUT, DEFAULT_POOL_MAX_SIZE,
    DEFAULT_PROBE_CACHE_TTL,
};
#[cfg(feature = "postgres")]
use crate::{CORRUPT, DEFAULT_PENDING_RESERVATION_TTL, UNAVAILABLE};

#[cfg(feature = "postgres")]
const REQUIRED_TLS_VERSION: &str = "TLSv1.3";

/// PostgreSQL connection and resource limits. The connection field is redacted
/// from Debug output because it may contain credentials.
#[cfg(feature = "postgres")]
#[derive(Clone)]
pub struct StoreConfig {
    pub(crate) connection: String,
    pub(crate) root_certificate_pem: Option<Vec<u8>>,
    pub(crate) leaf_certificate_pin: Option<[u8; 48]>,
    pub(crate) connect_timeout: Duration,
    pub(crate) statement_timeout: Duration,
    pub(crate) pending_reservation_ttl: Duration,
    pub(crate) max_object_bytes: usize,
    pub(crate) max_read_bytes: usize,
    pub(crate) pool_max_size: usize,
    pub(crate) pool_checkout_timeout: Duration,
    pub(crate) pool_idle_timeout: Duration,
    pub(crate) probe_cache_ttl: Duration,
}

#[cfg(feature = "postgres")]
impl fmt::Debug for StoreConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreConfig")
            .field("connection", &"<redacted>")
            .field(
                "root_certificate_pem",
                &self.root_certificate_pem.as_ref().map(|_| "<configured>"),
            )
            .field(
                "leaf_certificate_pin",
                &self.leaf_certificate_pin.as_ref().map(|_| "<configured>"),
            )
            .field("connect_timeout", &self.connect_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .field("pending_reservation_ttl", &self.pending_reservation_ttl)
            .field("max_object_bytes", &self.max_object_bytes)
            .field("max_read_bytes", &self.max_read_bytes)
            .field("pool_max_size", &self.pool_max_size)
            .field("pool_checkout_timeout", &self.pool_checkout_timeout)
            .field("pool_idle_timeout", &self.pool_idle_timeout)
            .field("probe_cache_ttl", &self.probe_cache_ttl)
            .finish()
    }
}

#[cfg(feature = "postgres")]
impl StoreConfig {
    /// Creates a TLS-verified configuration with finite default budgets.
    pub fn new(connection: impl Into<String>) -> Result<Self, StoreConfigError> {
        Self::with_limits(
            connection,
            Duration::from_secs(5),
            Duration::from_secs(15),
            DEFAULT_MAX_OBJECT_BYTES,
            DEFAULT_MAX_OBJECT_BYTES,
        )
    }

    /// Creates a configuration with explicit finite limits and timeouts.
    pub fn with_limits(
        connection: impl Into<String>,
        connect_timeout: Duration,
        statement_timeout: Duration,
        max_object_bytes: usize,
        max_read_bytes: usize,
    ) -> Result<Self, StoreConfigError> {
        let connection = connection.into();
        if connection.is_empty()
            || connect_timeout.is_zero()
            || statement_timeout.is_zero()
            || max_object_bytes == 0
            || max_read_bytes == 0
        {
            return Err(StoreConfigError::Invalid);
        }
        Ok(Self {
            connection,
            root_certificate_pem: None,
            leaf_certificate_pin: None,
            connect_timeout,
            statement_timeout,
            pending_reservation_ttl: DEFAULT_PENDING_RESERVATION_TTL,
            max_object_bytes,
            max_read_bytes,
            pool_max_size: DEFAULT_POOL_MAX_SIZE,
            pool_checkout_timeout: DEFAULT_POOL_CHECKOUT_TIMEOUT,
            pool_idle_timeout: DEFAULT_POOL_IDLE_TIMEOUT,
            probe_cache_ttl: DEFAULT_PROBE_CACHE_TTL,
        })
    }

    /// Sets the lease duration after which an orphaned pending reservation may
    /// be reaped by a subsequent reservation on the same `(operation, subject)`.
    pub fn with_pending_reservation_ttl(mut self, ttl: Duration) -> Result<Self, StoreConfigError> {
        if ttl.is_zero() {
            return Err(StoreConfigError::Invalid);
        }
        self.pending_reservation_ttl = ttl;
        Ok(self)
    }

    /// Adds a PEM root certificate while retaining platform trust roots.
    pub fn with_root_certificate_pem(mut self, pem: Vec<u8>) -> Self {
        self.root_certificate_pem = Some(pem);
        self
    }

    /// Pins the expected SHA-384 digest of the server's leaf certificate.
    pub fn with_leaf_certificate_pin(mut self, sha384_digest: [u8; 48]) -> Self {
        self.leaf_certificate_pin = Some(sha384_digest);
        self
    }

    /// Configures the strict upper bound on pooled PostgreSQL connections.
    pub fn with_pool_max_size(mut self, max_size: usize) -> Result<Self, StoreConfigError> {
        if max_size == 0 {
            return Err(StoreConfigError::Invalid);
        }
        self.pool_max_size = max_size;
        Ok(self)
    }

    /// Configures the maximum wait time when checking out a pooled connection.
    pub fn with_pool_checkout_timeout(
        mut self,
        timeout: Duration,
    ) -> Result<Self, StoreConfigError> {
        if timeout.is_zero() {
            return Err(StoreConfigError::Invalid);
        }
        self.pool_checkout_timeout = timeout;
        Ok(self)
    }

    /// Configures the idle duration after which unused pooled connections are evicted.
    pub fn with_pool_idle_timeout(mut self, timeout: Duration) -> Result<Self, StoreConfigError> {
        if timeout.is_zero() {
            return Err(StoreConfigError::Invalid);
        }
        self.pool_idle_timeout = timeout;
        Ok(self)
    }

    /// Configures the TTL for caching a healthy primary and synchronous-standby probe.
    ///
    /// A zero duration disables probe caching so every checkout runs the combined probe.
    pub fn with_probe_cache_ttl(mut self, ttl: Duration) -> Self {
        self.probe_cache_ttl = ttl;
        self
    }
}

/// Invalid store configuration.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreConfigError {
    /// A connection string, timeout or bound is invalid.
    Invalid,
}

#[cfg(feature = "postgres")]
impl fmt::Display for StoreConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid hosted-store configuration")
    }
}
#[cfg(feature = "postgres")]
impl std::error::Error for StoreConfigError {}

/// Redacted PostgreSQL TLS endpoint facts observed before authentication.
///
/// The digest is SHA-384 of the exact leaf certificate presented after the
/// PostgreSQL SSLRequest upgrade. No credential, query or payload bytes are
/// carried in this observation.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTlsEndpointObservation {
    /// SHA-384 of the authenticated leaf certificate.
    pub leaf_digest: [u8; 48],
}

/// Redacted PostgreSQL TLS session facts reread from the live backend.
#[cfg(feature = "postgres")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTlsSessionObservation {
    /// Whether PostgreSQL reports SSL/TLS active for the backend.
    pub ssl: bool,
    /// PostgreSQL-reported TLS protocol version label.
    pub protocol_version: String,
    /// PostgreSQL-reported cipher name, without key material or payload data.
    pub cipher: String,
}

#[cfg(feature = "postgres")]
pub(crate) fn build_tls_connector(config: &StoreConfig) -> Result<TlsConnector, StorageFailure> {
    let mut tls_builder = TlsConnector::builder();
    // native-tls 0.2 does not expose a Tlsv13 enum variant; enforce TLS 1.2
    // as the handshake floor and require TLSv1.3 via pg_stat_ssl reread.
    tls_builder.min_protocol_version(Some(Protocol::Tlsv12));
    if let Some(pem) = &config.root_certificate_pem {
        tls_builder.add_root_certificate(Certificate::from_pem(pem).map_err(|_| UNAVAILABLE)?);
    }
    tls_builder.build().map_err(|_| UNAVAILABLE)
}

#[cfg(feature = "postgres")]
pub(crate) fn probe_leaf_digest_with(
    parsed: &PgConfig,
    tls_connector: &TlsConnector,
    connect_timeout: Duration,
    statement_timeout: Duration,
    require_loopback: bool,
) -> Result<[u8; 48], StorageFailure> {
    let hosts = parsed.get_hosts();
    let ports = parsed.get_ports();
    if hosts.len() != 1 || ports.len() > 1 {
        return Err(UNAVAILABLE);
    }
    #[cfg_attr(not(unix), allow(irrefutable_let_patterns))]
    let postgres::config::Host::Tcp(host) = &hosts[0] else {
        return Err(UNAVAILABLE);
    };
    let port = ports.first().copied().unwrap_or(5432);
    let mut addresses = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| UNAVAILABLE)?;
    let Some(address) = addresses.next() else {
        return Err(UNAVAILABLE);
    };
    if addresses.next().is_some() || (require_loopback && !address.ip().is_loopback()) {
        return Err(UNAVAILABLE);
    }
    let mut stream =
        TcpStream::connect_timeout(&address, connect_timeout).map_err(|_| UNAVAILABLE)?;
    stream
        .set_read_timeout(Some(statement_timeout))
        .and_then(|()| stream.set_write_timeout(Some(statement_timeout)))
        .map_err(|_| UNAVAILABLE)?;
    stream
        .write_all(&8u32.to_be_bytes())
        .and_then(|()| stream.write_all(&80877103u32.to_be_bytes()))
        .and_then(|()| stream.flush())
        .map_err(|_| UNAVAILABLE)?;
    let mut response = [0u8; 1];
    stream.read_exact(&mut response).map_err(|_| UNAVAILABLE)?;
    if response != *b"S" {
        return Err(UNAVAILABLE);
    }
    let tls = tls_connector
        .connect(host, stream)
        .map_err(|_| UNAVAILABLE)?;
    let certificate = tls
        .peer_certificate()
        .map_err(|_| UNAVAILABLE)?
        .ok_or(UNAVAILABLE)?;
    let der = certificate.to_der().map_err(|_| UNAVAILABLE)?;
    Ok(sha384(&der))
}

#[cfg(any(feature = "postgres", test))]
#[cfg(feature = "postgres")]
pub(crate) fn verify_leaf_pin(
    expected: Option<[u8; 48]>,
    actual: &[u8; 48],
) -> Result<(), StorageFailure> {
    if let Some(pin) = expected
        && actual != &pin
    {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

#[cfg(feature = "postgres")]
pub(crate) fn validate_tls_session(
    ssl: bool,
    protocol_version: Option<String>,
    cipher: Option<String>,
) -> Result<PgTlsSessionObservation, StorageFailure> {
    if !ssl {
        return Err(UNAVAILABLE);
    }
    let protocol_version = protocol_version.ok_or(CORRUPT)?;
    let cipher = cipher.ok_or(CORRUPT)?;
    if protocol_version.is_empty() || cipher.is_empty() {
        return Err(CORRUPT);
    }
    if protocol_version != REQUIRED_TLS_VERSION {
        return Err(UNAVAILABLE);
    }
    Ok(PgTlsSessionObservation {
        ssl,
        protocol_version,
        cipher,
    })
}

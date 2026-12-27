//! Opt-in client transport helpers for explicit hosted commands.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pqvcs_hosted_net::tls::{PeerPin, TlsClient, TlsIdentityMaterial, TlsTrust};
use pqvcs_hosted_net::{
    AuthenticatedClient, CancellationToken, Deadline, HostedRequest, HostedResponse,
    HostedTransport, PeerCredential, PeerRole, TransportError,
};
use pqvcs_wire::hosted_enrollment::{LocalEnrollmentPin, TransferKind};
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Exact schema identifier for local appliance transport profiles (`.ord/hosted-transport`).
pub const TRANSPORT_PROFILE_SCHEMA: &str = "pqvcs/hosted-transport-profile/v1";
/// Exact schema identifier for client mTLS credential files.
pub const CLIENT_CREDENTIALS_SCHEMA: &str = "pqvcs/hosted-client-credentials/v1";

#[derive(Clone)]
enum ClientTransport {
    Plain(AuthenticatedClient),
    Tls(TlsClient),
}

impl fmt::Debug for ClientTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(client) => f.debug_tuple("Plain").field(client).finish(),
            Self::Tls(client) => f
                .debug_struct("Tls")
                .field("service_identity", &client.service_identity())
                .finish(),
        }
    }
}

/// A configured hosted client used only by commands that explicitly opt into
/// the `hosted-client` feature.
#[derive(Clone, Debug)]
pub struct HostedClient {
    transport: ClientTransport,
}

impl HostedClient {
    /// Creates a client from a pinned numeric endpoint and credential.
    ///
    /// Construction performs no name resolution or network I/O.
    pub fn new(
        endpoint: SocketAddr,
        identity: impl Into<String>,
        secret: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            transport: ClientTransport::Plain(AuthenticatedClient::new(
                endpoint,
                PeerCredential::client(identity, secret),
            )),
        }
    }

    /// Creates a mutually authenticated TLS 1.3 hosted client.
    ///
    /// Construction performs no network I/O.
    pub fn new_tls(client: TlsClient) -> Self {
        Self {
            transport: ClientTransport::Tls(client),
        }
    }

    /// Builds a mutually authenticated TLS 1.3 client from an appliance transport
    /// profile and local client credentials.
    pub fn from_profile_and_credentials(
        profile: &ClientTransportProfile,
        credentials: &ClientCredentials,
    ) -> Result<Self, TransportError> {
        let mut pins = BTreeMap::new();
        pins.insert(
            profile.service_identity.clone(),
            PeerPin {
                role: PeerRole::Operator,
                leaf_digests: BTreeSet::from([profile.service_leaf_digest]),
            },
        );
        let trust = TlsTrust {
            root_certs_der: vec![profile.ca_cert_der.clone()],
            pins,
            revoked_leaf_digests: BTreeSet::new(),
        };
        let material = TlsIdentityMaterial::from_der(
            credentials.cert_chain_der.clone(),
            credentials.private_key_pkcs8_der.clone(),
        );
        let peer_cred = PeerCredential::client(
            credentials.identity.clone(),
            credentials.peer_secret.clone(),
        );
        let tls_client = if let Ok(addr) = profile.endpoint.parse::<SocketAddr>() {
            TlsClient::new(addr, peer_cred, &material, trust, &profile.service_identity)?
        } else {
            TlsClient::resolve(
                profile.endpoint.as_str(),
                peer_cred,
                &material,
                trust,
                &profile.service_identity,
            )?
        };
        Ok(Self::new_tls(tls_client))
    }

    /// Sends one explicitly selected request with a bounded timeout.
    pub fn exchange(
        &self,
        request: HostedRequest,
        timeout: Duration,
    ) -> Result<HostedResponse, TransportError> {
        let deadline = Deadline::after(timeout);
        let cancel = CancellationToken::new();
        match &self.transport {
            ClientTransport::Plain(client) => client.exchange(request, deadline, &cancel),
            ClientTransport::Tls(client) => client.exchange(request, deadline, &cancel),
        }
    }

    /// Sends a request only when the pinned enrollment currently permits its
    /// transfer class. The sync gate is evaluated before any connection.
    pub fn exchange_permitted(
        &self,
        pin: &LocalEnrollmentPin,
        transfer: TransferKind,
        request: HostedRequest,
        timeout: Duration,
    ) -> Result<HostedResponse, TransportError> {
        if !pin.transfer_permitted(transfer) {
            return Err(TransportError::SyncDisabled);
        }
        self.exchange(request, timeout)
    }
}

/// Appliance TLS connection coordinates persisted locally during `ord hosted enroll --from-bundle`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientTransportProfile {
    /// Appliance TLS endpoint (`ip:port` or `host:port`).
    pub endpoint: String,
    /// Expected TLS 1.3 service identity (SNI and pin key).
    pub service_identity: String,
    /// Root CA certificate in DER format.
    pub ca_cert_der: Vec<u8>,
    /// Expected SHA-384 digest of the appliance leaf certificate.
    pub service_leaf_digest: [u8; 48],
    /// Optional path to a client credentials file.
    pub credentials_path: Option<String>,
}

impl ClientTransportProfile {
    /// Encodes the transport profile into a line-oriented text format.
    pub fn encode_text(&self) -> String {
        let mut out = String::new();
        out.push_str("schema = ");
        out.push_str(TRANSPORT_PROFILE_SCHEMA);
        out.push('\n');
        out.push_str("endpoint = ");
        out.push_str(&self.endpoint);
        out.push('\n');
        out.push_str("service_identity = ");
        out.push_str(&self.service_identity);
        out.push('\n');
        out.push_str("ca_cert_der_hex = ");
        out.push_str(&hex::encode(&self.ca_cert_der));
        out.push('\n');
        out.push_str("service_leaf_digest = ");
        out.push_str(&hex::encode(self.service_leaf_digest));
        out.push('\n');
        if let Some(path) = &self.credentials_path {
            out.push_str("credentials_path = ");
            out.push_str(path);
            out.push('\n');
        }
        out
    }

    /// Decodes a transport profile from its line-oriented text format.
    pub fn decode_text(input: &str) -> Result<Self, TransportError> {
        let map = parse_kv(input)?;
        if req(&map, "schema")? != TRANSPORT_PROFILE_SCHEMA {
            return Err(TransportError::MalformedFrame("transport profile schema"));
        }
        let endpoint = req(&map, "endpoint")?.to_owned();
        let service_identity = req(&map, "service_identity")?.to_owned();
        let ca_cert_der = hex::decode(req(&map, "ca_cert_der_hex")?)
            .map_err(|_| TransportError::MalformedFrame("ca_cert_der_hex"))?;
        let digest_bytes = hex::decode(req(&map, "service_leaf_digest")?)
            .map_err(|_| TransportError::MalformedFrame("service_leaf_digest"))?;
        let service_leaf_digest: [u8; 48] = digest_bytes
            .try_into()
            .map_err(|_| TransportError::MalformedFrame("service_leaf_digest length"))?;
        let credentials_path = map
            .get("credentials_path")
            .copied()
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        if endpoint.is_empty() || service_identity.is_empty() || ca_cert_der.is_empty() {
            return Err(TransportError::MalformedFrame(
                "transport profile empty field",
            ));
        }
        Ok(Self {
            endpoint,
            service_identity,
            ca_cert_der,
            service_leaf_digest,
            credentials_path,
        })
    }
}

/// Client mTLS and framed-authentication credentials provisioned by the appliance bootstrap.
#[derive(Clone, PartialEq, Eq)]
pub struct ClientCredentials {
    /// Authenticated peer identity name (e.g. `developer-client`).
    pub identity: String,
    /// Shared framed-authentication secret (>= 32 bytes).
    pub peer_secret: Vec<u8>,
    /// Client TLS DER certificate chain (leaf first).
    pub cert_chain_der: Vec<Vec<u8>>,
    /// Client TLS PKCS#8 DER private key.
    pub private_key_pkcs8_der: Vec<u8>,
}

impl fmt::Debug for ClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentials")
            .field("identity", &self.identity)
            .field("peer_secret", &"<redacted>")
            .field("cert_chain_len", &self.cert_chain_der.len())
            .field("private_key_pkcs8_der", &"<redacted>")
            .finish()
    }
}

impl ClientCredentials {
    /// Encodes client credentials into the line-oriented text format.
    pub fn encode_text(&self) -> String {
        let mut out = String::new();
        out.push_str("schema = ");
        out.push_str(CLIENT_CREDENTIALS_SCHEMA);
        out.push('\n');
        out.push_str("identity = ");
        out.push_str(&self.identity);
        out.push('\n');
        out.push_str("peer_secret_hex = ");
        out.push_str(&hex::encode(&self.peer_secret));
        out.push('\n');
        let chain_hex = self
            .cert_chain_der
            .iter()
            .map(hex::encode)
            .collect::<Vec<_>>()
            .join(",");
        out.push_str("cert_chain_der_hex = ");
        out.push_str(&chain_hex);
        out.push('\n');
        out.push_str("private_key_pkcs8_der_hex = ");
        out.push_str(&hex::encode(&self.private_key_pkcs8_der));
        out.push('\n');
        out
    }

    /// Decodes client credentials from the line-oriented text format.
    pub fn decode_text(input: &str) -> Result<Self, TransportError> {
        let map = parse_kv(input)?;
        if req(&map, "schema")? != CLIENT_CREDENTIALS_SCHEMA {
            return Err(TransportError::MalformedFrame("client credentials schema"));
        }
        let identity = req(&map, "identity")?.to_owned();
        let peer_secret = hex::decode(req(&map, "peer_secret_hex")?)
            .map_err(|_| TransportError::MalformedFrame("peer_secret_hex"))?;
        if peer_secret.len() < 32 {
            return Err(TransportError::AuthenticationFailed);
        }
        let mut cert_chain_der = Vec::new();
        for part in req(&map, "cert_chain_der_hex")?.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let der = hex::decode(trimmed)
                .map_err(|_| TransportError::MalformedFrame("cert_chain_der_hex"))?;
            cert_chain_der.push(der);
        }
        if cert_chain_der.is_empty() {
            return Err(TransportError::MalformedFrame("empty cert chain"));
        }
        let private_key_pkcs8_der = hex::decode(req(&map, "private_key_pkcs8_der_hex")?)
            .map_err(|_| TransportError::MalformedFrame("private_key_pkcs8_der_hex"))?;
        if identity.is_empty() || private_key_pkcs8_der.is_empty() {
            return Err(TransportError::MalformedFrame(
                "empty client credentials field",
            ));
        }
        Ok(Self {
            identity,
            peer_secret,
            cert_chain_der,
            private_key_pkcs8_der,
        })
    }
}

/// Fetches a signed enrollment bundle over HTTPS (TLS 1.3 only, HTTP/1.1 GET,
/// no redirects, bounded response size).
///
/// Requires `https://` URLs and refuses plaintext `http://` and HTTP redirects.
/// When `ca_cert_der` is supplied, it is added as the pinned trust anchor for
/// self-hosted appliance CAs.
pub fn fetch_https_bundle(
    url: &str,
    ca_cert_der: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    https_request("GET", url, None, &[], ca_cert_der, None, timeout, max_bytes)
}

/// Sends an HTTPS `POST` request with `application/json` body over TLS 1.3 only
/// (no redirects, bounded response size).
///
/// Used by `ord hosted login` to exchange an OIDC ID token for short-lived
/// per-user mTLS credentials on the self-hosted appliance.
pub fn post_https_json(
    url: &str,
    body: &[u8],
    ca_cert_der: Option<&[u8]>,
    server_name_override: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    https_request(
        "POST",
        url,
        Some("application/json"),
        body,
        ca_cert_der,
        server_name_override,
        timeout,
        max_bytes,
    )
}

/// Sends an HTTPS `POST` request with `application/x-www-form-urlencoded` body
/// over TLS 1.3 only (no redirects, bounded response size).
///
/// Used by `ord hosted login` for RFC 8628 OIDC device-code authorization.
pub fn post_https_form(
    url: &str,
    body: &[u8],
    ca_cert_der: Option<&[u8]>,
    server_name_override: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    https_request(
        "POST",
        url,
        Some("application/x-www-form-urlencoded"),
        body,
        ca_cert_der,
        server_name_override,
        timeout,
        max_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn https_request(
    method: &str,
    url: &str,
    content_type: Option<&str>,
    req_body: &[u8],
    ca_cert_der: Option<&[u8]>,
    server_name_override: Option<&str>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let rest = url
        .strip_prefix("https://")
        .ok_or(TransportError::MalformedFrame("expected https:// URL"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => {
            let auth = rest
                .get(..idx)
                .ok_or(TransportError::MalformedFrame("url"))?;
            let p = rest
                .get(idx..)
                .ok_or(TransportError::MalformedFrame("url"))?;
            (auth, p)
        }
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority.contains('@')
        || authority.chars().any(char::is_whitespace)
        || path.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
    {
        return Err(TransportError::MalformedFrame("invalid https url"));
    }

    let (host, port) = parse_host_port(authority)?;
    let connect_target = format!("{host}:{port}");
    let addresses = connect_target
        .to_socket_addrs()
        .map_err(|err| TransportError::Io(err.to_string()))?
        .collect::<Vec<_>>();
    let addr = addresses
        .first()
        .copied()
        .ok_or_else(|| TransportError::Io("no address resolved".to_owned()))?;

    let mut roots = RootCertStore::empty();
    if let Some(ca_der) = ca_cert_der {
        roots
            .add(CertificateDer::from(ca_der.to_vec()))
            .map_err(|_| TransportError::AuthenticationFailed)?;
    } else {
        return Err(TransportError::AuthenticationFailed);
    }

    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TransportError::AuthenticationFailed)?
        .with_root_certificates(roots)
        .with_no_client_auth();

    let sni_host = server_name_override.unwrap_or(host);
    let server_name = ServerName::try_from(sni_host.to_owned())
        .map_err(|_| TransportError::AuthenticationFailed)?;
    let start = Instant::now();
    let stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|err| TransportError::Io(err.to_string()))?;
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(TransportError::DeadlineExceeded);
    }
    stream
        .set_read_timeout(Some(remaining))
        .map_err(|err| TransportError::Io(err.to_string()))?;
    stream
        .set_write_timeout(Some(remaining))
        .map_err(|err| TransportError::Io(err.to_string()))?;

    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|_| TransportError::AuthenticationFailed)?;
    let mut tls = StreamOwned::new(conn, stream);

    let mut req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: ordinality-ord/1\r\n"
    );
    if let Some(ct) = content_type {
        req_head.push_str(&format!(
            "Content-Type: {ct}\r\nContent-Length: {}\r\n",
            req_body.len()
        ));
    }
    req_head.push_str("\r\n");
    tls.write_all(req_head.as_bytes())
        .and_then(|()| {
            if !req_body.is_empty() {
                tls.write_all(req_body)
            } else {
                Ok(())
            }
        })
        .and_then(|()| tls.flush())
        .map_err(|err| TransportError::Io(err.to_string()))?;

    let header_budget = 8_192usize;
    let total_budget = max_bytes.saturating_add(header_budget);
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if start.elapsed() >= timeout {
            return Err(TransportError::DeadlineExceeded);
        }
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let slice = buf.get(..n).ok_or(TransportError::FrameTooLarge)?;
                if raw.len().saturating_add(slice.len()) > total_budget {
                    return Err(TransportError::FrameTooLarge);
                }
                raw.extend_from_slice(slice);
            }
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(TransportError::DeadlineExceeded);
            }
            Err(err) => return Err(TransportError::Io(err.to_string())),
        }
    }

    let split = find_header_end(&raw).ok_or(TransportError::MalformedFrame(
        "missing HTTP header terminator",
    ))?;
    let header_bytes = raw
        .get(..split)
        .ok_or(TransportError::MalformedFrame("http headers"))?;
    let body_start = split
        .checked_add(4)
        .ok_or(TransportError::MalformedFrame("http body offset"))?;
    let body = raw
        .get(body_start..)
        .ok_or(TransportError::MalformedFrame("http body"))?;
    if body.len() > max_bytes {
        return Err(TransportError::FrameTooLarge);
    }

    let header_text = std::str::from_utf8(header_bytes)
        .map_err(|_| TransportError::MalformedFrame("http headers utf8"))?;
    let status_line = header_text
        .lines()
        .next()
        .ok_or(TransportError::MalformedFrame("missing HTTP status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(TransportError::MalformedFrame("invalid HTTP status code"))?;
    if (300..400).contains(&status_code) {
        return Err(TransportError::RedirectDenied);
    }
    if status_code != 200 {
        let detail = std::str::from_utf8(body).unwrap_or("").trim();
        if detail.is_empty() {
            return Err(TransportError::Rejected(format!(
                "HTTPS {method} returned HTTP {status_code}"
            )));
        }
        return Err(TransportError::Rejected(format!(
            "HTTPS {method} returned HTTP {status_code}: {detail}"
        )));
    }
    Ok(body.to_vec())
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_host_port(authority: &str) -> Result<(&str, u16), TransportError> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let end = bracketed
            .find(']')
            .ok_or(TransportError::MalformedFrame("ipv6 host"))?;
        let host = bracketed
            .get(..end)
            .ok_or(TransportError::MalformedFrame("ipv6 host"))?;
        let after_idx = end
            .checked_add(1)
            .ok_or(TransportError::MalformedFrame("ipv6 port"))?;
        let rest = bracketed
            .get(after_idx..)
            .ok_or(TransportError::MalformedFrame("ipv6 port"))?;
        let port = if rest.is_empty() {
            443
        } else {
            let p = rest
                .strip_prefix(':')
                .ok_or(TransportError::MalformedFrame("ipv6 port separator"))?;
            p.parse::<u16>()
                .map_err(|_| TransportError::MalformedFrame("port"))?
        };
        return Ok((host, port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| TransportError::MalformedFrame("port"))?;
            Ok((host, port))
        }
        _ => Ok((authority, 443)),
    }
}

fn parse_kv(input: &str) -> Result<BTreeMap<&str, &str>, TransportError> {
    let mut map = BTreeMap::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(TransportError::MalformedFrame("line missing '='"));
        };
        if map.insert(key.trim(), value.trim()).is_some() {
            return Err(TransportError::MalformedFrame("duplicate key"));
        }
    }
    Ok(map)
}

fn req<'a>(map: &BTreeMap<&'a str, &'a str>, key: &'static str) -> Result<&'a str, TransportError> {
    map.get(key)
        .copied()
        .ok_or(TransportError::MalformedFrame(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_hosted_net::HostedScope;
    use pqvcs_wire::hosted_enrollment::{
        EnrollmentPreview, EvidenceClass, HostedGrant, HostedRepositoryIdentity,
        HostedScope as EnrollmentScope, RetentionTerms, TransferChoices,
    };
    use std::collections::BTreeSet;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    fn pin() -> LocalEnrollmentPin {
        let identity = HostedRepositoryIdentity::new(
            [2; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-strict-v1".to_vec(),
        )
        .unwrap();
        let preview = EnrollmentPreview::new(
            EnrollmentScope::new(
                [1; 16],
                identity,
                [3; 16],
                [4; 16],
                b"refs/heads/main".to_vec(),
            )
            .unwrap(),
            [5; 48],
            BTreeSet::from([HostedGrant::EnrolledReader]),
            TransferChoices::none().with(TransferKind::PolicyDistribution),
            BTreeSet::from([EvidenceClass::PolicyReleases]),
            RetentionTerms {
                retention_ms: 10,
                cancellation_export_ms: 5,
            },
            [6; 48],
        )
        .unwrap();
        let digest = preview.digest().unwrap();
        LocalEnrollmentPin::approve(preview, digest).unwrap()
    }

    fn request() -> HostedRequest {
        HostedRequest {
            scope: HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap(),
            operation: "status".into(),
            request_id: b"r1".to_vec(),
            expected_revision: 0,
            payload: Vec::new(),
        }
    }

    #[test]
    fn disabled_sync_is_refused_before_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let accepted_bg = Arc::clone(&accepted);
        let stop = Arc::new(AtomicUsize::new(0));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while stop_bg.load(Ordering::SeqCst) == 0 {
                if listener.accept().is_ok() {
                    accepted_bg.fetch_add(1, Ordering::SeqCst);
                }
                thread::sleep(Duration::from_millis(2));
            }
        });

        let mut pin = pin();
        pin.disable_sync();
        let client = HostedClient::new(
            addr,
            "client",
            b"test-peer-secret-32-bytes-long!!!!".to_vec(),
        );
        assert_eq!(
            client
                .exchange_permitted(
                    &pin,
                    TransferKind::PolicyDistribution,
                    request(),
                    Duration::from_millis(50),
                )
                .unwrap_err(),
            TransportError::SyncDisabled
        );

        stop.store(1, Ordering::SeqCst);
        let _ = handle.join();
        assert_eq!(
            accepted.load(Ordering::SeqCst),
            0,
            "SyncDisabled must refuse before opening any TCP socket"
        );
    }

    #[test]
    fn transport_profile_and_credentials_round_trip() {
        let profile = ClientTransportProfile {
            endpoint: "127.0.0.1:8443".to_owned(),
            service_identity: "appliance.ordinality.local".to_owned(),
            ca_cert_der: vec![0x30, 0x82, 0x01, 0x0a],
            service_leaf_digest: [0xab; 48],
            credentials_path: Some("/etc/ord/client.conf".to_owned()),
        };
        let encoded = profile.encode_text();
        assert_eq!(
            ClientTransportProfile::decode_text(&encoded).unwrap(),
            profile
        );

        let creds = ClientCredentials {
            identity: "developer-client".to_owned(),
            peer_secret: vec![0x42; 32],
            cert_chain_der: vec![vec![0x30, 0x01], vec![0x30, 0x02]],
            private_key_pkcs8_der: vec![0x30, 0x03, 0x04],
        };
        let creds_encoded = creds.encode_text();
        assert_eq!(
            ClientCredentials::decode_text(&creds_encoded).unwrap(),
            creds
        );
    }

    #[test]
    fn fetch_https_bundle_downloads_over_tls13_and_rejects_plaintext_and_redirects() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyUsagePurpose, PublicKeyData, SerialNumber, SignatureAlgorithm, SigningKey,
            PKCS_ECDSA_P256_SHA256,
        };
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use rustls::{ServerConfig, ServerConnection, StreamOwned};

        // Plaintext HTTP must be refused immediately.
        assert!(fetch_https_bundle(
            "http://127.0.0.1:80/bundle.txt",
            None,
            Duration::from_secs(1),
            65536
        )
        .is_err());

        struct TestKey {
            kp: EcdsaKeyPair,
            pub_bytes: Vec<u8>,
            pkcs8: Vec<u8>,
        }
        impl TestKey {
            fn new() -> Self {
                let rng = SystemRandom::new();
                let alg = &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING;
                let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
                let kp = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref()).unwrap();
                let pub_bytes = kp.public_key().as_ref().to_vec();
                Self {
                    kp,
                    pub_bytes,
                    pkcs8: doc.as_ref().to_vec(),
                }
            }
        }
        impl PublicKeyData for TestKey {
            fn der_bytes(&self) -> &[u8] {
                &self.pub_bytes
            }
            fn algorithm(&self) -> &'static SignatureAlgorithm {
                &PKCS_ECDSA_P256_SHA256
            }
        }
        impl SigningKey for TestKey {
            fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
                self.kp
                    .sign(&SystemRandom::new(), msg)
                    .map(|s| s.as_ref().to_vec())
                    .map_err(|_| rcgen::Error::RingUnspecified)
            }
        }

        let ca_key = TestKey::new();
        let mut ca_params = CertificateParams::default();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "test-https-ca");
        ca_params.serial_number = Some(SerialNumber::from_slice(&[1]));
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_der = ca_cert.der().to_vec();

        let srv_key = TestKey::new();
        let mut srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        srv_params
            .distinguished_name
            .push(DnType::CommonName, "127.0.0.1");
        srv_params.serial_number = Some(SerialNumber::from_slice(&[2]));
        srv_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![CertificateDer::from(srv_cert.der().to_vec())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(srv_key.pkcs8)),
                )
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let expected_body = b"schema = pqvcs/hosted-enrollment-bundle/v1\ntest = ok\n".to_vec();
        let body_clone = expected_body.clone();
        let server_handle = thread::spawn(move || {
            for (idx, resp_status) in [(0, "200 OK"), (1, "302 Found")] {
                let (stream, _) = listener.accept().unwrap();
                let conn = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
                let mut tls = StreamOwned::new(conn, stream);
                let mut req_buf = [0u8; 512];
                let _ = tls.read(&mut req_buf);
                let resp = if idx == 0 {
                    format!(
                        "HTTP/1.1 {resp_status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_clone.len()
                    )
                } else {
                    format!("HTTP/1.1 {resp_status}\r\nLocation: https://evil.example/\r\nConnection: close\r\n\r\n")
                };
                let _ = tls.write_all(resp.as_bytes());
                if idx == 0 {
                    let _ = tls.write_all(&body_clone);
                }
                let _ = tls.flush();
            }
        });

        let url = format!("https://127.0.0.1:{port}/bundle.txt");
        let fetched = fetch_https_bundle(&url, Some(&ca_der), Duration::from_secs(5), 65536)
            .expect("TLS 1.3 HTTPS bundle fetch must succeed");
        assert_eq!(fetched, expected_body);

        // Redirect response (302) must be refused.
        assert!(
            fetch_https_bundle(&url, Some(&ca_der), Duration::from_secs(5), 65536).is_err(),
            "HTTP 302 redirect must be refused"
        );

        let _ = server_handle.join();
    }
}

use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

use crate::accept_poll::CancellationToken;
use crate::client::ExchangeFailure;
use crate::framing::sign_auth_response;
#[cfg(test)]
use crate::framing::{
    descriptor_from_bytes, encode_auth_frame_bytes, encode_hello_v1_bytes, sign_parts,
};
use crate::protocol::{Deadline, HostedRequest, HostedResponse, HostedScope, TransportError};
use crate::server::AuthFrame;
use crate::{CHALLENGE_TAG, ERROR_TAG, MAX_FRAME_BYTES, REQUEST_TAG, RESPONSE_TAG};

pub(crate) fn put_scope(out: &mut Vec<u8>, scope: &HostedScope) -> Result<(), TransportError> {
    out.extend_from_slice(&scope.team);
    out.extend_from_slice(&scope.repository);
    out.extend_from_slice(&scope.authority_journal);
    out.extend_from_slice(&scope.target_log);
    put_bytes(out, scope.target.as_bytes(), "scope.target")
}
pub(crate) fn read_scope(r: &mut Reader<'_>) -> Result<HostedScope, TransportError> {
    let team = r.fixed::<16>("scope.team")?;
    let repository = r.fixed::<16>("scope.repository")?;
    let authority_journal = r.fixed::<16>("scope.authorityJournal")?;
    let target_log = r.fixed::<16>("scope.targetLog")?;
    let target = String::from_utf8(r.bytes(256, "scope.target")?)
        .map_err(|_| TransportError::MalformedFrame("scope.target"))?;
    HostedScope::new(team, repository, authority_journal, target_log, target)
}
pub(crate) fn put_bytes(
    out: &mut Vec<u8>,
    bytes: &[u8],
    field: &'static str,
) -> Result<(), TransportError> {
    let len = u32::try_from(bytes.len()).map_err(|_| TransportError::MalformedFrame(field))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}
pub(crate) fn read_ascii(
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
pub(crate) fn bounded(bytes: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    if bytes.len() > MAX_FRAME_BYTES {
        Err(TransportError::FrameTooLarge)
    } else {
        Ok(bytes)
    }
}
pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
pub(crate) fn random_id() -> Result<[u8; 16], TransportError> {
    let mut id = [0u8; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| TransportError::Io("secure randomness unavailable".into()))?;
    Ok(id)
}
#[cfg(test)]
pub(crate) fn sign_bytes(secret: &[u8], bytes: &[u8]) -> Vec<u8> {
    sign_parts(secret, &[bytes]).to_vec()
}
#[cfg(test)]
pub(crate) fn descriptor(request: &HostedRequest) -> Result<[u8; 48], TransportError> {
    Ok(descriptor_from_bytes(&request.encode()?))
}
#[cfg(test)]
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
#[cfg(test)]
pub(crate) fn response_material(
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
#[cfg(test)]
pub(crate) fn encode_hello(
    identity: &str,
    request: &HostedRequest,
    descriptor: [u8; 48],
) -> Result<Vec<u8>, TransportError> {
    encode_hello_v1_bytes(identity, &request.encode()?, descriptor)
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
#[cfg(test)]
pub(crate) fn encode_auth_frame(
    request: &HostedRequest,
    token: [u8; 16],
    nonce: [u8; 16],
    signature: &[u8],
) -> Result<Vec<u8>, TransportError> {
    encode_auth_frame_bytes(&request.encode()?, token, nonce, signature)
}
pub(crate) fn decode_auth_frame(bytes: &[u8]) -> Result<AuthFrame<'_>, TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(REQUEST_TAG)?;
    let token = r.fixed::<16>("token")?;
    let nonce = r.fixed::<16>("nonce")?;
    let signature = r.bytes_slice(64, "signature")?;
    let request_bytes = r.bytes_slice(MAX_FRAME_BYTES, "request")?;
    let request = HostedRequest::decode(request_bytes)?;
    r.finish()?;
    Ok((request, request_bytes, token, nonce, signature))
}
pub(crate) fn encode_auth_response(
    response: &[u8],
    token: [u8; 16],
    session: [u8; 16],
    signature: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::with_capacity(
        RESPONSE_TAG
            .len()
            .saturating_add(16)
            .saturating_add(16)
            .saturating_add(4)
            .saturating_add(signature.len())
            .saturating_add(4)
            .saturating_add(response.len()),
    );
    out.extend_from_slice(RESPONSE_TAG);
    out.extend_from_slice(&token);
    out.extend_from_slice(&session);
    put_bytes(&mut out, signature, "response.signature")?;
    put_bytes(&mut out, response, "response")?;
    bounded(out)
}
pub(crate) fn decode_auth_response_or_error(
    bytes: &[u8],
    secret: &[u8],
    expected_token: [u8; 16],
    expected_session: [u8; 16],
    request_descriptor: [u8; 48],
) -> Result<HostedResponse, TransportError> {
    if bytes.starts_with(ERROR_TAG) {
        let mut r = Reader::new(bytes);
        r.tag(ERROR_TAG)?;
        let code = r.bytes_slice(64, "error")?;
        r.finish()?;
        return Err(decode_error_code(code));
    }
    let mut r = Reader::new(bytes);
    r.tag(RESPONSE_TAG)?;
    let token = r.fixed::<16>("response.token")?;
    let session = r.fixed::<16>("response.session")?;
    let signature = r.bytes_slice(64, "response.signature")?;
    let response_bytes = r.bytes_slice(MAX_FRAME_BYTES, "response")?;
    r.finish()?;
    if token != expected_token || session != expected_session {
        return Err(TransportError::AuthenticationFailed);
    }
    let expected = sign_auth_response(secret, response_bytes, token, session, request_descriptor)?;
    if !constant_time_eq(signature, &expected) {
        return Err(TransportError::AuthenticationFailed);
    }
    HostedResponse::decode(response_bytes)
}
pub(crate) struct ClassifiedIoError {
    pub(crate) error: TransportError,
    pub(crate) stale_peer_closed: bool,
}

impl ClassifiedIoError {
    pub(crate) fn into_pre_request_failure(self) -> ExchangeFailure {
        if self.stale_peer_closed {
            ExchangeFailure::RetryablePreRequest(self.error)
        } else {
            ExchangeFailure::Fatal(self.error)
        }
    }
}

fn is_stale_close_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

pub(crate) fn write_frame<S: Write>(
    stream: &mut S,
    body: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), TransportError> {
    write_frame_classified(stream, body, deadline, cancel).map_err(|err| err.error)
}

pub(crate) fn write_frame_classified<S: Write>(
    stream: &mut S,
    body: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), ClassifiedIoError> {
    if body.len() > MAX_FRAME_BYTES {
        return Err(ClassifiedIoError {
            error: TransportError::FrameTooLarge,
            stale_peer_closed: false,
        });
    };
    if cancel.is_cancelled() {
        return Err(ClassifiedIoError {
            error: TransportError::Cancelled,
            stale_peer_closed: false,
        });
    };
    let len = u32::try_from(body.len())
        .map_err(|_| ClassifiedIoError {
            error: TransportError::FrameTooLarge,
            stale_peer_closed: false,
        })?
        .to_be_bytes();
    let mut framed = Vec::with_capacity(len.len() + body.len());
    framed.extend_from_slice(&len);
    framed.extend_from_slice(body);
    write_all_until_classified(stream, &framed, deadline, cancel)
}

pub(crate) fn read_frame<S: Read>(
    stream: &mut S,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, TransportError> {
    read_frame_classified(stream, deadline, cancel).map_err(|err| err.error)
}

pub(crate) fn read_frame_classified<S: Read>(
    stream: &mut S,
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ClassifiedIoError> {
    if cancel.is_cancelled() {
        return Err(ClassifiedIoError {
            error: TransportError::Cancelled,
            stale_peer_closed: false,
        });
    };
    let mut len = [0u8; 4];
    read_exact_until_classified(stream, &mut len, deadline, cancel)?;
    let size = usize::try_from(u32::from_be_bytes(len)).map_err(|_| ClassifiedIoError {
        error: TransportError::FrameTooLarge,
        stale_peer_closed: false,
    })?;
    if size > MAX_FRAME_BYTES {
        return Err(ClassifiedIoError {
            error: TransportError::FrameTooLarge,
            stale_peer_closed: false,
        });
    };
    let mut body = vec![0u8; size];
    read_exact_until_classified(stream, &mut body, deadline, cancel)?;
    Ok(body)
}

pub(crate) enum KeepAliveFrame {
    Frame(Vec<u8>),
    WouldBlock,
    Closed,
}

/// Reads the next keep-alive request frame from a resumed (readable) stream.
/// Returns `Ok(KeepAliveFrame::Closed)` without recording an error if the peer
/// closes cleanly or `cancel` fires before any byte of the next frame arrives,
/// and `Ok(KeepAliveFrame::WouldBlock)` if no request byte is ready yet.
pub(crate) fn read_resumed_keep_alive_frame<S: Read>(
    stream: &mut S,
    cancel: &CancellationToken,
) -> Result<KeepAliveFrame, TransportError> {
    let mut len = [0u8; 4];
    let mut offset = 0;
    loop {
        if cancel.is_cancelled() {
            return Ok(KeepAliveFrame::Closed);
        }
        match stream.read(&mut len[offset..]) {
            Ok(0) => return Ok(KeepAliveFrame::Closed),
            Ok(read) => {
                offset += read;
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                return Ok(KeepAliveFrame::WouldBlock);
            }
            Err(error) if is_stale_close_kind(error.kind()) => {
                return Ok(KeepAliveFrame::Closed);
            }
            Err(error) => return Err(io_error(error)),
        }
    }
    if offset < len.len() {
        read_exact_until_classified(
            stream,
            &mut len[offset..],
            Deadline::after(Duration::from_secs(5)),
            cancel,
        )
        .map_err(|err| err.error)?;
    }
    let size =
        usize::try_from(u32::from_be_bytes(len)).map_err(|_| TransportError::FrameTooLarge)?;
    if size > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge);
    }
    let mut body = vec![0u8; size];
    read_exact_until_classified(
        stream,
        &mut body,
        Deadline::after(Duration::from_secs(5)),
        cancel,
    )
    .map_err(|err| err.error)?;
    Ok(KeepAliveFrame::Frame(body))
}

fn read_exact_until_classified<S: Read>(
    stream: &mut S,
    buffer: &mut [u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), ClassifiedIoError> {
    let mut offset = 0;
    while offset < buffer.len() {
        if cancel.is_cancelled() {
            return Err(ClassifiedIoError {
                error: TransportError::Cancelled,
                stale_peer_closed: false,
            });
        }
        deadline.remaining().map_err(|error| ClassifiedIoError {
            error,
            stale_peer_closed: false,
        })?;
        match stream.read(&mut buffer[offset..]) {
            Ok(0) => {
                return Err(ClassifiedIoError {
                    error: TransportError::Io(
                        std::io::Error::from(std::io::ErrorKind::UnexpectedEof).to_string(),
                    ),
                    stale_peer_closed: true,
                });
            }
            Ok(read) => offset += read,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                let stale = is_stale_close_kind(error.kind());
                return Err(ClassifiedIoError {
                    error: io_error(error),
                    stale_peer_closed: stale,
                });
            }
        }
    }
    Ok(())
}

fn write_all_until_classified<S: Write>(
    stream: &mut S,
    buffer: &[u8],
    deadline: Deadline,
    cancel: &CancellationToken,
) -> Result<(), ClassifiedIoError> {
    let mut offset = 0;
    while offset < buffer.len() {
        if cancel.is_cancelled() {
            return Err(ClassifiedIoError {
                error: TransportError::Cancelled,
                stale_peer_closed: false,
            });
        }
        deadline.remaining().map_err(|error| ClassifiedIoError {
            error,
            stale_peer_closed: false,
        })?;
        match stream.write(&buffer[offset..]) {
            Ok(0) => {
                return Err(ClassifiedIoError {
                    error: TransportError::Io("socket write returned zero".into()),
                    stale_peer_closed: true,
                });
            }
            Ok(written) => offset += written,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => {
                let stale = is_stale_close_kind(error.kind());
                return Err(ClassifiedIoError {
                    error: io_error(error),
                    stale_peer_closed: stale,
                });
            }
        }
    }
    Ok(())
}
pub(crate) fn io_error(error: std::io::Error) -> TransportError {
    if matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        TransportError::DeadlineExceeded
    } else {
        TransportError::Io(error.to_string())
    }
}

pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }
    pub(crate) fn tag(&mut self, tag: &[u8]) -> Result<(), TransportError> {
        if self.bytes.get(..tag.len()) != Some(tag) {
            return Err(TransportError::UnknownFrame);
        }
        self.pos = tag.len();
        Ok(())
    }
    pub(crate) fn fixed<const N: usize>(
        &mut self,
        field: &'static str,
    ) -> Result<[u8; N], TransportError> {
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
    pub(crate) fn bytes_slice(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<&'a [u8], TransportError> {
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
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(TransportError::MalformedFrame(field))?;
        self.pos = end;
        Ok(slice)
    }
    pub(crate) fn bytes(
        &mut self,
        max: usize,
        field: &'static str,
    ) -> Result<Vec<u8>, TransportError> {
        self.bytes_slice(max, field).map(|slice| slice.to_vec())
    }
    pub(crate) fn u64(&mut self, field: &'static str) -> Result<u64, TransportError> {
        Ok(u64::from_be_bytes(self.fixed::<8>(field)?))
    }
    pub(crate) fn u32(&mut self, field: &'static str) -> Result<u32, TransportError> {
        Ok(u32::from_be_bytes(self.fixed::<4>(field)?))
    }
    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }
    pub(crate) fn finish(&self) -> Result<(), TransportError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(TransportError::MalformedFrame("trailing"))
        }
    }
}

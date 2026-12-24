//! Versioned hello (`v1` / `v2`), streaming HMAC-SHA384, and encode-once auth
//! frame helpers for `pqvcs-hosted-net`.

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::hmac::{Context as HmacContext, Key, HMAC_SHA384};

use crate::{
    bounded, put_bytes, put_scope, read_ascii, read_scope, HostedScope, Reader, TransportError,
    HELLO_TAG, MAX_FRAME_BYTES, MAX_PAYLOAD_BYTES, OPERATIONS, REQUEST_TAG, SIGNATURE_TAG,
};

pub(crate) const HELLO_V2_TAG: &[u8] = b"pqvcs/hostedhello/v2\0";

pub(crate) fn sign_parts(secret: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let key = Key::new(HMAC_SHA384, secret);
    let mut ctx = HmacContext::with_key(&key);
    ctx.update(SIGNATURE_TAG);
    for part in parts {
        ctx.update(part);
    }
    let tag = ctx.sign();
    let mut out = [0u8; 48];
    out.copy_from_slice(tag.as_ref());
    out
}

pub(crate) fn sign_auth_request(
    secret: &[u8],
    request_bytes: &[u8],
    token: [u8; 16],
    nonce: [u8; 16],
    session: [u8; 16],
) -> [u8; 48] {
    sign_parts(secret, &[request_bytes, &token, &nonce, &session])
}

pub(crate) fn sign_auth_response(
    secret: &[u8],
    response_bytes: &[u8],
    token: [u8; 16],
    session: [u8; 16],
    request_descriptor: [u8; 48],
) -> Result<[u8; 48], TransportError> {
    if response_bytes.len() > MAX_FRAME_BYTES {
        return Err(TransportError::FrameTooLarge);
    }
    Ok(sign_parts(
        secret,
        &[response_bytes, &token, &session, &request_descriptor],
    ))
}

pub(crate) fn descriptor_from_bytes(request_bytes: &[u8]) -> [u8; 48] {
    let d = digest(&SHA384, request_bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(d.as_ref());
    out
}

pub(crate) fn encode_hello_v2(
    identity: &str,
    scope: &HostedScope,
    descriptor: [u8; 48],
) -> Result<Vec<u8>, TransportError> {
    let cap = HELLO_V2_TAG
        .len()
        .saturating_add(4)
        .saturating_add(identity.len())
        .saturating_add(68)
        .saturating_add(scope.target.len())
        .saturating_add(48);
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(HELLO_V2_TAG);
    put_bytes(&mut out, identity.as_bytes(), "identity")?;
    put_scope(&mut out, scope)?;
    out.extend_from_slice(&descriptor);
    bounded(out)
}

pub(crate) fn encode_hello_v1_bytes(
    identity: &str,
    request_bytes: &[u8],
    descriptor: [u8; 48],
) -> Result<Vec<u8>, TransportError> {
    let cap = HELLO_TAG
        .len()
        .saturating_add(4)
        .saturating_add(identity.len())
        .saturating_add(48)
        .saturating_add(request_bytes.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(HELLO_TAG);
    put_bytes(&mut out, identity.as_bytes(), "identity")?;
    out.extend_from_slice(&descriptor);
    out.extend_from_slice(request_bytes);
    bounded(out)
}

fn decode_request_scope_only(bytes: &[u8]) -> Result<HostedScope, TransportError> {
    let mut r = Reader::new(bytes);
    r.tag(REQUEST_TAG)?;
    let scope_bytes = r.bytes_slice(512, "scope")?;
    let mut scope_reader = Reader::new(scope_bytes);
    let scope = read_scope(&mut scope_reader)?;
    scope_reader.finish()?;
    let operation_bytes = r.bytes_slice(128, "operation")?;
    if operation_bytes.is_empty() || !operation_bytes.is_ascii() || operation_bytes.contains(&b'/')
    {
        return Err(TransportError::MalformedFrame("operation"));
    }
    let operation = std::str::from_utf8(operation_bytes)
        .map_err(|_| TransportError::MalformedFrame("operation"))?;
    if !OPERATIONS.contains(&operation) {
        return Err(TransportError::UnknownFrame);
    }
    let request_id = r.bytes_slice(128, "requestID")?;
    if request_id.is_empty() {
        return Err(TransportError::MalformedFrame("requestID"));
    }
    let _expected_revision = r.u64("expectedRevision")?;
    let _payload = r.bytes_slice(MAX_PAYLOAD_BYTES, "payload")?;
    r.finish()?;
    Ok(scope)
}

pub(crate) fn decode_hello(
    bytes: &[u8],
) -> Result<(String, HostedScope, [u8; 48]), TransportError> {
    if bytes.starts_with(HELLO_V2_TAG) {
        let mut r = Reader::new(bytes);
        r.tag(HELLO_V2_TAG)?;
        let identity = read_ascii(&mut r, "identity", 128)?;
        let scope = read_scope(&mut r)?;
        let descriptor = r.fixed::<48>("descriptor")?;
        r.finish()?;
        Ok((identity, scope, descriptor))
    } else if bytes.starts_with(HELLO_TAG) {
        let mut r = Reader::new(bytes);
        r.tag(HELLO_TAG)?;
        let identity = read_ascii(&mut r, "identity", 128)?;
        let descriptor = r.fixed::<48>("descriptor")?;
        let scope = decode_request_scope_only(r.rest())?;
        Ok((identity, scope, descriptor))
    } else {
        Err(TransportError::UnknownFrame)
    }
}

pub(crate) fn encode_auth_frame_bytes(
    request_bytes: &[u8],
    token: [u8; 16],
    nonce: [u8; 16],
    signature: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let cap = REQUEST_TAG
        .len()
        .saturating_add(16)
        .saturating_add(16)
        .saturating_add(4)
        .saturating_add(signature.len())
        .saturating_add(4)
        .saturating_add(request_bytes.len());
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(REQUEST_TAG);
    out.extend_from_slice(&token);
    out.extend_from_slice(&nonce);
    put_bytes(&mut out, signature, "signature")?;
    put_bytes(&mut out, request_bytes, "request")?;
    bounded(out)
}

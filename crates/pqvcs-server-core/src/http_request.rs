//! `http-request/v1` wire records (approved wire table 1.21).
//!
//! An HTTP request authentication payload is
//!
//! ```text
//! tag(pqvcs/http-request/v1) || SH || CTX || U(method) || B(route)
//! || ID(body) || D(token) || D(nonce) || U(expiresMs)
//! ```
//!
//! `U` is a big-endian `u64`, `N` a big-endian `u32`, `B(x)` is `N(len)||x`,
//! `D` is a 16-byte `B`, `ID` is `B("sha384"|"sha512")||B(digest)`, `SH` is
//! `B(profile)||B(algorithm)||L(B(48-byte component Key_ID))`, and `CTX` is
//! `D(domain)||D(journal)||B(repo)||D(targetLog)||U(policyEpoch)`. In `CTX`,
//! `repo` is empty only for a domain operation; otherwise it is exactly the 16
//! raw repository bytes.
//!
//! The record is authentication evidence for one API request only. It is never
//! a log record and admission gives no log rights. Signature verification and
//! the signer-role/purpose rules are outside this byte codec: the detached
//! signature package is not part of this payload.
//!
//! The pure codec cannot mint or consume server state. [`Expect`] therefore
//! pins the server challenge binding for the current TLS session and principal
//! (`method`, `route`, `body` and `token`; `ctx.policyEpoch` pins the epoch),
//! the verification time, and the pre-state consumption flags. A conforming
//! server must atomically consume a successfully verified token before dispatch
//! and retain the redeemed nonce until expiry. A consumed token or reused nonce
//! is reported as `StaleNonce`; an HTTP adapter can translate a resent token
//! whose payload differs from the original to status 422. A request carried on
//! a 0-RTT connection is refused as `NotEnabled` at tag offset 0.
//!
//! The wire table does not define a more precise route grammar. This module
//! uses the URI path form needed to make the stated canonical rules objective:
//! ASCII, rooted at `/`, no empty segments apart from the root itself, no `.`
//! or `..` segments, no query/percent/fragment bytes, and only unreserved or
//! URI path characters. A non-canonical route is `InvalidValue` at the first
//! byte of the route length prefix, as the row's "route length" position says.

#![warn(missing_docs)]

use std::fmt;

use crate::config::{Profile, ProfileSet};
use crate::error::{DomainError, RefusalReason};

/// Exact record tag, including its terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/http-request/v1\0";
/// Width of every `D` identifier and of a nonempty repository identifier in `CTX`.
pub const CTX_ID_LEN: usize = 16;
/// Width of a component Key_ID.
pub const KEY_ID_LEN: usize = 48;
/// Digest width for SHA-384 object IDs.
pub const SHA384_DIGEST_LEN: usize = 48;
/// Digest width for SHA-512 object IDs.
pub const SHA512_DIGEST_LEN: usize = 64;

const PROFILE_DEFAULT_ID: &[u8] = b"pqvcs-profile-default-v1";
const PROFILE_STRICT_ID: &[u8] = b"pqvcs-profile-strict-v1";
const SH_PROFILE_CONTENT_OFFSET: usize = 26;
const MIN_KEY_ID_ITEM_LEN: usize = 52;

/// Refusal labels used by this wire format, from table section 3.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorLabel {
    /// The tag is not exactly `pqvcs/http-request/v1\0`.
    UnknownRecord,
    /// The record's profile or transport capability is not enabled.
    NotEnabled,
    /// Input ends inside a fixed-width scalar or length prefix.
    Truncated,
    /// Bytes remain after the final field.
    TrailingBytes,
    /// A length or count exceeds the remaining input or a stated fixed width.
    Malformed,
    /// A value is outside its closed set, range or canonical form.
    InvalidValue,
    /// A bound context or challenge field differs from its pin.
    ScopeMismatch,
    /// The token or nonce was already consumed, or the request is expired.
    StaleNonce,
}

impl ErrorLabel {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_WIRE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_WIRE_NOT_ENABLED",
            Self::Truncated => "ERR_WIRE_TRUNCATED",
            Self::TrailingBytes => "ERR_WIRE_TRAILING_BYTES",
            Self::Malformed => "ERR_WIRE_MALFORMED",
            Self::InvalidValue => "ERR_WIRE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_WIRE_SCOPE_MISMATCH",
            Self::StaleNonce => "ERR_WIRE_STALE_NONCE",
        }
    }
}

/// A wire refusal with the table field name and decisive byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireError {
    /// Refusal label.
    pub label: ErrorLabel,
    /// Field path using the names in the wire table.
    pub field: &'static str,
    /// Zero-based byte offset prescribed by table section 3.1/3.1a.
    pub offset: usize,
}

impl WireError {
    const fn new(label: ErrorLabel, field: &'static str, offset: usize) -> Self {
        Self {
            label,
            field,
            offset,
        }
    }
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at byte {}",
            self.label.code(),
            self.field,
            self.offset
        )
    }
}

impl std::error::Error for WireError {}

impl From<WireError> for DomainError {
    fn from(error: WireError) -> Self {
        let reason = match error.label {
            ErrorLabel::NotEnabled => RefusalReason::CapabilityUnavailable,
            ErrorLabel::ScopeMismatch => match error.field {
                "ctx.domain" => RefusalReason::AuthorityDomainMismatch,
                "ctx.repo" => RefusalReason::RepoLogMismatch,
                "ctx.journal" | "ctx.targetLog" => RefusalReason::LogIdMismatch,
                "ctx.policyEpoch" => RefusalReason::AuthorityEraMismatch,
                _ => RefusalReason::MalformedInput,
            },
            ErrorLabel::UnknownRecord
            | ErrorLabel::Truncated
            | ErrorLabel::TrailingBytes
            | ErrorLabel::Malformed
            | ErrorLabel::InvalidValue
            | ErrorLabel::StaleNonce => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Signature algorithm named by a signed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignatureAlgorithm {
    /// Pure ML-DSA-87, the strict-profile algorithm (`ML-DSA-87`).
    MlDsa87,
    /// RFC composite ML-DSA-87 + ECDSA P-384 algorithm.
    CompositeMlDsa87EcdsaP384,
    /// Interim empty-context composite ML-DSA-87 + ECDSA P-384 algorithm.
    InterimMlDsa87EcdsaP384,
}

impl SignatureAlgorithm {
    /// ASCII algorithm identifier on the wire.
    pub const fn id(self) -> &'static [u8] {
        match self {
            Self::MlDsa87 => b"ML-DSA-87",
            Self::CompositeMlDsa87EcdsaP384 => b"id-MLDSA87-ECDSA-P384-SHA512",
            Self::InterimMlDsa87EcdsaP384 => b"pqvcs-interim-MLDSA87-ECDSA-P384-SHA512",
        }
    }

    /// Profile this algorithm belongs to.
    pub const fn profile(self) -> Profile {
        match self {
            Self::MlDsa87 => Profile::Strict,
            Self::CompositeMlDsa87EcdsaP384 | Self::InterimMlDsa87EcdsaP384 => Profile::Default,
        }
    }

    fn from_id(id: &[u8]) -> Option<Self> {
        [
            Self::MlDsa87,
            Self::CompositeMlDsa87EcdsaP384,
            Self::InterimMlDsa87EcdsaP384,
        ]
        .iter()
        .copied()
        .find(|algorithm| algorithm.id() == id)
    }
}

/// A validated signed header (`SH`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedHeader {
    /// Profile named by H2.
    pub profile: Profile,
    /// Signature algorithm named by H3.
    pub algorithm: SignatureAlgorithm,
    /// Component Key_IDs: one for strict ML-DSA-87, exactly two for composite.
    pub key_ids: Vec<[u8; KEY_ID_LEN]>,
}

pub(crate) const fn expected_signed_header_key_count(profile: Profile) -> usize {
    match profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    }
}

pub(crate) fn adjacent_duplicate_key_id(
    previous: Option<[u8; KEY_ID_LEN]>,
    key_id: [u8; KEY_ID_LEN],
) -> bool {
    previous == Some(key_id)
}

/// Whether a signed header has the shape required by the `http-request/v1` wire rules.
pub(crate) fn valid_signed_header_shape(header: &SignedHeader) -> bool {
    if header.algorithm.profile() != header.profile
        || header.key_ids.len() != expected_signed_header_key_count(header.profile)
    {
        return false;
    }
    let mut previous = None;
    for key_id in &header.key_ids {
        if adjacent_duplicate_key_id(previous, *key_id) {
            return false;
        }
        previous = Some(*key_id);
    }
    true
}

/// Hash algorithm named by the request body `ID`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HashAlgorithm {
    /// SHA-384, with a 48-byte digest.
    Sha384,
    /// SHA-512, with a 64-byte digest.
    Sha512,
}

impl HashAlgorithm {
    /// ASCII algorithm identifier on the wire.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Sha384 => b"sha384",
            Self::Sha512 => b"sha512",
        }
    }

    /// Exact digest width in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha384 => SHA384_DIGEST_LEN,
            Self::Sha512 => SHA512_DIGEST_LEN,
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        if name == b"sha384" {
            Some(Self::Sha384)
        } else if name == b"sha512" {
            Some(Self::Sha512)
        } else {
            None
        }
    }
}

/// A typed digest of the actual request entity, including an empty entity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BodyId {
    /// Hash algorithm.
    pub algorithm: HashAlgorithm,
    /// Raw digest bytes, exactly the width required by `algorithm`.
    pub digest: Vec<u8>,
}

/// The request context (`CTX`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Ctx {
    /// Authority domain identifier.
    pub domain: [u8; CTX_ID_LEN],
    /// Domain journal identifier.
    pub journal: [u8; CTX_ID_LEN],
    /// Raw 16-byte repository identifier, or `None` for a domain operation.
    pub repo: Option<[u8; CTX_ID_LEN]>,
    /// Target log identifier.
    pub target_log: [u8; CTX_ID_LEN],
    /// Policy epoch.
    pub policy_epoch: u64,
}

/// Verifier pins supplied to decoding.
///
/// The method, route, body and token are the server challenge binding for the
/// current TLS session and principal. `token_consumed` and `nonce_redeemed`
/// describe the pre-state before this request. `now_ms` is supplied by the
/// verifier because this core reads no wall clock; a request is expired when
/// `expiresMs <= now_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Expected context, including the challenge's epoch.
    pub ctx: Ctx,
    /// Actual HTTP method of the request being authenticated.
    pub method: Method,
    /// Actual canonical ASCII path of the request being authenticated.
    pub route: Vec<u8>,
    /// Digest of the actual request entity, including an empty entity.
    pub body: BodyId,
    /// One-use server challenge minted for this binding.
    pub token: [u8; CTX_ID_LEN],
    /// Whether this token was already consumed in the pre-state.
    pub token_consumed: bool,
    /// Whether this nonce was already redeemed for the same challenge scope.
    pub nonce_redeemed: bool,
    /// Verification time in milliseconds since the Unix epoch.
    pub now_ms: u64,
    /// Whether the request arrived on a 0-RTT connection.
    pub zero_rtt: bool,
}

/// HTTP method discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Method {
    /// 1: POST.
    Post,
    /// 2: PUT.
    Put,
    /// 3: DELETE.
    Delete,
}

impl Method {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::Post => 1,
            Self::Put => 2,
            Self::Delete => 3,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Post),
            2 => Some(Self::Put),
            3 => Some(Self::Delete),
            _ => None,
        }
    }
}

/// A decoded `http-request/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Signed header of the human signer.
    pub signed_header: SignedHeader,
    /// Request context.
    pub ctx: Ctx,
    /// HTTP method.
    pub method: Method,
    /// Canonical ASCII API path.
    pub route: Vec<u8>,
    /// Digest of the actual request entity.
    pub body: BodyId,
    /// Server one-use challenge token.
    pub token: [u8; CTX_ID_LEN],
    /// Client nonce retained until expiry.
    pub nonce: [u8; CTX_ID_LEN],
    /// Expiry time in milliseconds since the Unix epoch.
    pub expires_ms: u64,
}

impl HttpRequest {
    /// Decodes exactly one canonical payload against the verifier's pins.
    pub fn decode(bytes: &[u8], expect: &Expect) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        if expect.zero_rtt {
            return Err(WireError::new(ErrorLabel::NotEnabled, "tag", 0));
        }
        let signed_header = decode_signed_header(&mut reader)?;
        let ctx = decode_ctx(&mut reader, expect)?;

        let (method_code, method_at) = reader.u("method")?;
        let method = Method::from_code(method_code)
            .ok_or_else(|| WireError::new(ErrorLabel::InvalidValue, "method", method_at))?;
        if method != expect.method {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "method",
                method_at,
            ));
        }

        let route_span = reader.b("route")?;
        if !canonical_route(route_span.bytes) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "route",
                route_span.prefix,
            ));
        }
        if route_span.bytes != expect.route {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "route",
                route_span.content,
            ));
        }
        let route = route_span.bytes.to_vec();

        let (body, body_alg_at, body_digest_at) = decode_body_id(&mut reader)?;
        if body.algorithm != expect.body.algorithm {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "body.alg",
                body_alg_at,
            ));
        }
        if body.digest != expect.body.digest {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "body.digest",
                body_digest_at,
            ));
        }

        let token_span = reader.fixed_b(CTX_ID_LEN, "token")?;
        let token = array16(token_span.bytes);
        if token != expect.token {
            return Err(WireError::new(
                ErrorLabel::ScopeMismatch,
                "token",
                token_span.content,
            ));
        }
        if expect.token_consumed {
            return Err(WireError::new(
                ErrorLabel::StaleNonce,
                "token",
                token_span.content,
            ));
        }

        let nonce_span = reader.fixed_b(CTX_ID_LEN, "nonce")?;
        let nonce = array16(nonce_span.bytes);
        if expect.nonce_redeemed {
            return Err(WireError::new(
                ErrorLabel::StaleNonce,
                "nonce",
                nonce_span.content,
            ));
        }

        let (expires_ms, expires_at) = reader.u("expiresMs")?;
        if expires_ms <= expect.now_ms {
            return Err(WireError::new(
                ErrorLabel::StaleNonce,
                "expiresMs",
                expires_at,
            ));
        }
        reader.finish()?;

        Ok(Self {
            signed_header,
            ctx,
            method,
            route,
            body,
            token,
            nonce,
            expires_ms,
        })
    }

    /// Encodes this payload in canonical byte form.
    ///
    /// Public fields make a non-canonical route, wrong digest width or bad
    /// signed-header shape constructible; those are refused rather than emitted.
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::new();
        out.extend_from_slice(TAG);
        encode_signed_header(&self.signed_header, &mut out)?;
        encode_ctx(&self.ctx, &mut out)?;
        put_u(&mut out, self.method.code());

        let route_prefix = out.len();
        if !canonical_route(&self.route) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "route",
                route_prefix,
            ));
        }
        put_b(&mut out, &self.route, "route")?;
        encode_body_id(&self.body, &mut out)?;
        put_b(&mut out, &self.token, "token")?;
        put_b(&mut out, &self.nonce, "nonce")?;
        put_u(&mut out, self.expires_ms);
        Ok(out)
    }

    /// Authoritative core admission gate.
    ///
    /// This format has status `core`, so a canonically encodable payload under
    /// an active signed-header profile passes this gate. Request freshness and
    /// challenge binding are enforced when bytes are decoded against [`Expect`];
    /// signature verification, signer role and API-purpose authorization remain
    /// verifier responsibilities. A refusal allocates no state and is deterministic.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), WireError> {
        if !active.contains(self.signed_header.profile) {
            return Err(WireError::new(
                ErrorLabel::NotEnabled,
                "sh.profile",
                SH_PROFILE_CONTENT_OFFSET,
            ));
        }
        self.encode().map(|_| ())
    }
}

fn decode_signed_header(reader: &mut Reader<'_>) -> Result<SignedHeader, WireError> {
    let profile_span = reader.b("sh.profile")?;
    let profile = profile_from_id(profile_span.bytes).ok_or_else(|| {
        WireError::new(ErrorLabel::InvalidValue, "sh.profile", profile_span.content)
    })?;

    let algorithm_span = reader.b("sh.algorithm")?;
    let algorithm = SignatureAlgorithm::from_id(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        )
    })?;
    if algorithm.profile() != profile {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_span.content,
        ));
    }

    let (count, count_at) = reader.count(MIN_KEY_ID_ITEM_LEN, "sh.keyIDs")?;
    let expected_count = expected_signed_header_key_count(profile);
    if count != expected_count {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }
    let mut key_ids = Vec::with_capacity(count);
    let mut previous: Option<[u8; KEY_ID_LEN]> = None;
    for _ in 0..count {
        let key_span = reader.fixed_b(KEY_ID_LEN, "sh.keyID")?;
        let key_id = array48(key_span.bytes);
        if adjacent_duplicate_key_id(previous, key_id) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "sh.keyID",
                key_span.content,
            ));
        }
        previous = Some(key_id);
        key_ids.push(key_id);
    }
    Ok(SignedHeader {
        profile,
        algorithm,
        key_ids,
    })
}

fn encode_signed_header(header: &SignedHeader, out: &mut Vec<u8>) -> Result<(), WireError> {
    let profile_id = match header.profile {
        Profile::Default => PROFILE_DEFAULT_ID,
        Profile::Strict => PROFILE_STRICT_ID,
    };
    put_b(out, profile_id, "sh.profile")?;
    let algorithm_at = put_b(out, header.algorithm.id(), "sh.algorithm")?;
    if header.algorithm.profile() != header.profile {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            algorithm_at,
        ));
    }
    let count_at = out.len();
    let expected_count = expected_signed_header_key_count(header.profile);
    if header.key_ids.len() != expected_count {
        return Err(WireError::new(
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            count_at,
        ));
    }
    put_n(out, header.key_ids.len(), "sh.keyIDs")?;
    let mut previous: Option<[u8; KEY_ID_LEN]> = None;
    for key_id in &header.key_ids {
        let content_at = put_b(out, key_id, "sh.keyID")?;
        if adjacent_duplicate_key_id(previous, *key_id) {
            return Err(WireError::new(
                ErrorLabel::InvalidValue,
                "sh.keyID",
                content_at,
            ));
        }
        previous = Some(*key_id);
    }
    Ok(())
}

fn decode_ctx(reader: &mut Reader<'_>, expect: &Expect) -> Result<Ctx, WireError> {
    let domain = pinned_d(reader, "ctx.domain", &expect.ctx.domain)?;
    let journal = pinned_d(reader, "ctx.journal", &expect.ctx.journal)?;

    let repo_span = reader.b("ctx.repo")?;
    let repo = if repo_span.bytes.is_empty() {
        None
    } else if repo_span.bytes.len() == CTX_ID_LEN {
        Some(array16(repo_span.bytes))
    } else {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            "ctx.repo",
            repo_span.prefix,
        ));
    };
    if repo != expect.ctx.repo {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.repo",
            repo_span.content,
        ));
    }

    let target_log = pinned_d(reader, "ctx.targetLog", &expect.ctx.target_log)?;
    let (policy_epoch, epoch_at) = reader.u("ctx.policyEpoch")?;
    if policy_epoch != expect.ctx.policy_epoch {
        return Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            epoch_at,
        ));
    }
    Ok(Ctx {
        domain,
        journal,
        repo,
        target_log,
        policy_epoch,
    })
}

fn encode_ctx(ctx: &Ctx, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, &ctx.domain, "ctx.domain")?;
    put_b(out, &ctx.journal, "ctx.journal")?;
    match &ctx.repo {
        Some(repo) => put_b(out, repo, "ctx.repo")?,
        None => put_b(out, &[], "ctx.repo")?,
    };
    put_b(out, &ctx.target_log, "ctx.targetLog")?;
    put_u(out, ctx.policy_epoch);
    Ok(())
}

fn pinned_d(
    reader: &mut Reader<'_>,
    field: &'static str,
    expected: &[u8; CTX_ID_LEN],
) -> Result<[u8; CTX_ID_LEN], WireError> {
    let span = reader.fixed_b(CTX_ID_LEN, field)?;
    let value = array16(span.bytes);
    if value == *expected {
        Ok(value)
    } else {
        Err(WireError::new(
            ErrorLabel::ScopeMismatch,
            field,
            span.content,
        ))
    }
}

fn decode_body_id(reader: &mut Reader<'_>) -> Result<(BodyId, usize, usize), WireError> {
    let algorithm_span = reader.b("body.alg")?;
    let algorithm = HashAlgorithm::from_name(algorithm_span.bytes).ok_or_else(|| {
        WireError::new(ErrorLabel::InvalidValue, "body.alg", algorithm_span.content)
    })?;
    let digest_span = reader.fixed_b(algorithm.digest_len(), "body.digest")?;
    Ok((
        BodyId {
            algorithm,
            digest: digest_span.bytes.to_vec(),
        },
        algorithm_span.content,
        digest_span.content,
    ))
}

fn encode_body_id(id: &BodyId, out: &mut Vec<u8>) -> Result<(), WireError> {
    put_b(out, id.algorithm.name(), "body.alg")?;
    let digest_prefix = out.len();
    if id.digest.len() != id.algorithm.digest_len() {
        return Err(WireError::new(
            ErrorLabel::Malformed,
            "body.digest",
            digest_prefix,
        ));
    }
    put_b(out, &id.digest, "body.digest")?;
    Ok(())
}

pub(crate) fn canonical_route(route: &[u8]) -> bool {
    if !route.iter().all(|byte| route_byte_ok(*byte)) {
        return false;
    }
    if route == b"/" {
        return true;
    }
    if route.first() != Some(&b'/') {
        return false;
    }
    let mut count = 0usize;
    for segment in route.split(|byte| *byte == b'/').skip(1) {
        if segment.is_empty() || segment == b"." || segment == b".." {
            return false;
        }
        count = count.saturating_add(1);
    }
    count != 0
}

fn route_byte_ok(byte: u8) -> bool {
    if !byte.is_ascii() || matches!(byte, b'?' | b'%' | b'#' | b'\\') {
        return false;
    }
    byte == b'/'
        || byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | 0x27
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

fn profile_from_id(id: &[u8]) -> Option<Profile> {
    if id == PROFILE_DEFAULT_ID {
        Some(Profile::Default)
    } else if id == PROFILE_STRICT_ID {
        Some(Profile::Strict)
    } else {
        None
    }
}

fn array16(bytes: &[u8]) -> [u8; CTX_ID_LEN] {
    let mut out = [0u8; CTX_ID_LEN];
    for (dst, src) in out.iter_mut().zip(bytes.iter().copied()) {
        *dst = src;
    }
    out
}

fn array48(bytes: &[u8]) -> [u8; KEY_ID_LEN] {
    let mut out = [0u8; KEY_ID_LEN];
    for (dst, src) in out.iter_mut().zip(bytes.iter().copied()) {
        *dst = src;
    }
    out
}

fn put_u(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_n(out: &mut Vec<u8>, len: usize, field: &'static str) -> Result<(), WireError> {
    let at = out.len();
    let len = u32::try_from(len).map_err(|_| WireError::new(ErrorLabel::Malformed, field, at))?;
    out.extend_from_slice(&len.to_be_bytes());
    Ok(())
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<usize, WireError> {
    put_n(out, bytes.len(), field)?;
    let content = out.len();
    out.extend_from_slice(bytes);
    Ok(content)
}

/// A byte-string span and the positions needed by table section 3.1a.
#[derive(Debug, Clone, Copy)]
struct Span<'a> {
    bytes: &'a [u8],
    prefix: usize,
    content: usize,
}

/// Forward-only input cursor. All multi-byte arithmetic is checked before use.
#[derive(Debug)]
struct Reader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.input.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize, field: &'static str) -> Result<&'a [u8], WireError> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.input.len());
        let Some(end) = end else {
            return Err(WireError::new(
                ErrorLabel::Truncated,
                field,
                self.input.len(),
            ));
        };
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| WireError::new(ErrorLabel::Truncated, field, self.input.len()))?;
        self.pos = end;
        Ok(bytes)
    }

    fn tag(&mut self, tag: &[u8]) -> Result<(), WireError> {
        if self.input.len() < tag.len() {
            if tag.starts_with(self.input) {
                return Err(WireError::new(
                    ErrorLabel::Truncated,
                    "tag",
                    self.input.len(),
                ));
            }
            return Err(WireError::new(ErrorLabel::UnknownRecord, "tag", 0));
        }
        if self.input.get(..tag.len()) == Some(tag) {
            self.pos = tag.len();
            Ok(())
        } else {
            Err(WireError::new(ErrorLabel::UnknownRecord, "tag", 0))
        }
    }

    fn u(&mut self, field: &'static str) -> Result<(u64, usize), WireError> {
        let start = self.pos;
        let bytes = self.take(8, field)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(bytes);
        Ok((u64::from_be_bytes(raw), start.saturating_add(7)))
    }

    fn n(&mut self, field: &'static str) -> Result<(u32, usize), WireError> {
        let prefix = self.pos;
        let bytes = self.take(4, field)?;
        let mut raw = [0u8; 4];
        raw.copy_from_slice(bytes);
        Ok((u32::from_be_bytes(raw), prefix))
    }

    fn b(&mut self, field: &'static str) -> Result<Span<'a>, WireError> {
        let (len32, prefix) = self.n(field)?;
        let len = usize::try_from(len32)
            .map_err(|_| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        if len > self.remaining() {
            return Err(WireError::new(ErrorLabel::Malformed, field, prefix));
        }
        let content = self.pos;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        let bytes = self
            .input
            .get(self.pos..end)
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, prefix))?;
        self.pos = end;
        Ok(Span {
            bytes,
            prefix,
            content,
        })
    }

    fn fixed_b(&mut self, width: usize, field: &'static str) -> Result<Span<'a>, WireError> {
        let span = self.b(field)?;
        if span.bytes.len() == width {
            Ok(span)
        } else {
            Err(WireError::new(ErrorLabel::Malformed, field, span.prefix))
        }
    }

    fn count(
        &mut self,
        min_item_len: usize,
        field: &'static str,
    ) -> Result<(usize, usize), WireError> {
        let (count32, count_at) = self.n(field)?;
        let count = usize::try_from(count32)
            .map_err(|_| WireError::new(ErrorLabel::Malformed, field, count_at))?;
        let needed = count
            .checked_mul(min_item_len.max(1))
            .ok_or_else(|| WireError::new(ErrorLabel::Malformed, field, count_at))?;
        if needed > self.remaining() {
            return Err(WireError::new(ErrorLabel::Malformed, field, count_at));
        }
        Ok((count, count_at))
    }

    fn finish(&self) -> Result<(), WireError> {
        if self.pos == self.input.len() {
            Ok(())
        } else {
            Err(WireError::new(
                ErrorLabel::TrailingBytes,
                "trailing",
                self.pos,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C11: http-request/v1 wire codec and admission
    use super::*;
    use crate::config::Profile;

    fn test_n(value: usize) -> Vec<u8> {
        u32::try_from(value).unwrap().to_be_bytes().to_vec()
    }

    fn test_u(value: u64) -> Vec<u8> {
        value.to_be_bytes().to_vec()
    }

    fn test_b(bytes: &[u8]) -> Vec<u8> {
        let mut out = test_n(bytes.len());
        out.extend_from_slice(bytes);
        out
    }

    fn test_d(fill: u8) -> Vec<u8> {
        test_b(&[fill; 16])
    }

    fn test_k(fill: u8) -> Vec<u8> {
        test_b(&[fill; 48])
    }

    #[derive(Clone)]
    struct Parts(Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        fn bytes(&self) -> Vec<u8> {
            self.0
                .iter()
                .flat_map(|(_, bytes)| bytes.iter().copied())
                .collect()
        }

        fn at(&self, name: &str) -> usize {
            let mut at = 0;
            for (part, bytes) in &self.0 {
                if *part == name {
                    return at;
                }
                at += bytes.len();
            }
            panic!("unknown test part {name}");
        }

        fn with(&self, name: &str, replacement: Vec<u8>) -> Self {
            let mut out = self.clone();
            let mut found = false;
            for (part, bytes) in &mut out.0 {
                if *part == name {
                    *bytes = replacement.clone();
                    found = true;
                }
            }
            assert!(found, "unknown test part {name}");
            out
        }
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", b"pqvcs/http-request/v1\0".to_vec()),
            ("sh.profile", test_b(b"pqvcs-profile-strict-v1")),
            ("sh.algorithm", test_b(b"ML-DSA-87")),
            ("sh.keyIDs", test_n(1)),
            ("sh.keyID", test_k(0x11)),
            ("ctx.domain", test_d(1)),
            ("ctx.journal", test_d(2)),
            ("ctx.repo", test_d(3)),
            ("ctx.targetLog", test_d(4)),
            ("ctx.policyEpoch", test_u(7)),
            ("method", test_u(1)),
            ("route", test_b(b"/v1/repos/change")),
            ("body.alg", test_b(b"sha384")),
            ("body.digest", test_b(&[6; 48])),
            ("token", test_d(7)),
            ("nonce", test_d(8)),
            ("expiresMs", test_u(2_000)),
        ])
    }

    fn composite_parts() -> Parts {
        let mut key_ids = test_k(0x21);
        key_ids.extend_from_slice(&test_k(0x22));
        parts()
            .with("sh.profile", test_b(b"pqvcs-profile-default-v1"))
            .with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512"))
            .with("sh.keyIDs", test_n(2))
            .with("sh.keyID", key_ids)
    }

    fn duplicate_composite_key_parts() -> (Parts, usize) {
        let mut key_ids = test_k(0x21);
        key_ids.extend_from_slice(&test_k(0x21));
        let p = composite_parts().with("sh.keyID", key_ids);
        let second_content = p.at("sh.keyID") + 52 + 4;
        (p, second_content)
    }

    fn ctx() -> Ctx {
        Ctx {
            domain: [1; 16],
            journal: [2; 16],
            repo: Some([3; 16]),
            target_log: [4; 16],
            policy_epoch: 7,
        }
    }

    fn body() -> BodyId {
        BodyId {
            algorithm: HashAlgorithm::Sha384,
            digest: vec![6; 48],
        }
    }

    fn pins() -> Expect {
        Expect {
            ctx: ctx(),
            method: Method::Post,
            route: b"/v1/repos/change".to_vec(),
            body: body(),
            token: [7; 16],
            token_consumed: false,
            nonce_redeemed: false,
            now_ms: 1_000,
            zero_rtt: false,
        }
    }

    fn expected_record() -> HttpRequest {
        HttpRequest {
            signed_header: SignedHeader {
                profile: Profile::Strict,
                algorithm: SignatureAlgorithm::MlDsa87,
                key_ids: vec![[0x11; 48]],
            },
            ctx: ctx(),
            method: Method::Post,
            route: b"/v1/repos/change".to_vec(),
            body: body(),
            token: [7; 16],
            nonce: [8; 16],
            expires_ms: 2_000,
        }
    }

    fn decode_parts(parts: &Parts) -> Result<HttpRequest, WireError> {
        HttpRequest::decode(&parts.bytes(), &pins())
    }

    fn error(label: ErrorLabel, field: &'static str, offset: usize) -> WireError {
        WireError::new(label, field, offset)
    }

    fn assert_error(parts: &Parts, label: ErrorLabel, field: &'static str, offset: usize) {
        assert_eq!(decode_parts(parts), Err(error(label, field, offset)));
    }

    fn write_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn expected_truncation_error(parts: &Parts, cut: usize) -> WireError {
        let key_count_at = parts.at("sh.keyIDs");
        let first_key_at = parts.at("sh.keyID");
        let minimum_list_end = first_key_at + MIN_KEY_ID_ITEM_LEN;
        if cut >= first_key_at && cut < minimum_list_end {
            return error(ErrorLabel::Malformed, "sh.keyIDs", key_count_at);
        }

        let mut start = 0usize;
        for (field, bytes) in &parts.0 {
            let field: &'static str = field;
            let end = start + bytes.len();
            if cut < end {
                if field == "tag"
                    || matches!(
                        field,
                        "sh.keyIDs" | "ctx.policyEpoch" | "method" | "expiresMs"
                    )
                {
                    return error(ErrorLabel::Truncated, field, cut);
                }
                let content = start + 4;
                if cut < content {
                    return error(ErrorLabel::Truncated, field, cut);
                }
                return error(ErrorLabel::Malformed, field, start);
            }
            start = end;
        }
        panic!("cut {cut} is outside the valid vector");
    }

    #[test]
    fn positive_vector_decodes_and_reencodes_byte_for_byte() {
        let p = parts();
        let bytes = p.bytes();
        const TAG_HEX: [u8; 22] = [
            0x70, 0x71, 0x76, 0x63, 0x73, 0x2f, 0x68, 0x74, 0x74, 0x70, 0x2d, 0x72, 0x65, 0x71,
            0x75, 0x65, 0x73, 0x74, 0x2f, 0x76, 0x31, 0x00,
        ];
        assert_eq!(TAG.len(), 22);
        assert_eq!(&bytes[..TAG.len()], &TAG_HEX);
        assert_eq!(bytes.len(), 344);

        let record = HttpRequest::decode(&bytes, &pins()).unwrap();
        assert_eq!(record, expected_record());
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );

        let root_parts = p.with("route", test_b(b"/"));
        let mut root_pins = pins();
        root_pins.route = b"/".to_vec();
        let root = HttpRequest::decode(&root_parts.bytes(), &root_pins).unwrap();
        assert_eq!(root.encode().unwrap(), root_parts.bytes());

        let domain_parts = p.with("ctx.repo", test_b(&[]));
        let mut domain_pins = pins();
        domain_pins.ctx.repo = None;
        let domain = HttpRequest::decode(&domain_parts.bytes(), &domain_pins).unwrap();
        assert_eq!(domain.encode().unwrap(), domain_parts.bytes());

        let sha512_parts = p
            .with("body.alg", test_b(b"sha512"))
            .with("body.digest", test_b(&[9; 64]));
        let mut sha512_pins = pins();
        sha512_pins.body = BodyId {
            algorithm: HashAlgorithm::Sha512,
            digest: vec![9; 64],
        };
        let wide = HttpRequest::decode(&sha512_parts.bytes(), &sha512_pins).unwrap();
        assert_eq!(wide.encode().unwrap(), sha512_parts.bytes());
    }

    #[test]
    fn composite_signed_header_roundtrips_and_duplicate_key_ids_are_invalid() {
        let p = composite_parts();
        let bytes = p.bytes();
        let record = HttpRequest::decode(&bytes, &pins()).unwrap();
        assert_eq!(record.signed_header.profile, Profile::Default);
        assert_eq!(
            record.signed_header.algorithm,
            SignatureAlgorithm::CompositeMlDsa87EcdsaP384
        );
        assert_eq!(
            record.signed_header.key_ids,
            vec![[0x21; KEY_ID_LEN], [0x22; KEY_ID_LEN]]
        );
        assert_eq!(record.encode().unwrap(), bytes);
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Default)),
            Ok(())
        );

        let (duplicate, second_content) = duplicate_composite_key_parts();
        assert_error(
            &duplicate,
            ErrorLabel::InvalidValue,
            "sh.keyID",
            second_content,
        );

        let mut duplicate_record = record;
        duplicate_record.signed_header.key_ids[1] = [0x21; KEY_ID_LEN];
        assert_eq!(
            duplicate_record.encode(),
            Err(error(ErrorLabel::InvalidValue, "sh.keyID", second_content,))
        );
    }

    #[test]
    fn near_miss_tags_are_unknown_record_at_zero() {
        for tag in [
            &b"pqvcs/http-request/v2\0"[..],
            b"pqvcs/Http-request/v1\0",
            b"pqvcs/http-request/v1x",
        ] {
            assert_eq!(tag.len(), TAG.len());
            assert_error(
                &parts().with("tag", tag.to_vec()),
                ErrorLabel::UnknownRecord,
                "tag",
                0,
            );
        }
    }

    #[test]
    fn signed_header_field_negatives_have_exact_positions() {
        let p = parts();
        assert_error(
            &p.with("sh.profile", test_b(b"pqvcs-profile-unknown")),
            ErrorLabel::InvalidValue,
            "sh.profile",
            p.at("sh.profile") + 4,
        );
        assert_error(
            &p.with("sh.algorithm", test_b(b"ML-DSA-88")),
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            p.at("sh.algorithm") + 4,
        );
        assert_error(
            &p.with("sh.algorithm", test_b(b"id-MLDSA87-ECDSA-P384-SHA512")),
            ErrorLabel::InvalidValue,
            "sh.algorithm",
            p.at("sh.algorithm") + 4,
        );
        assert_error(
            &p.with("sh.keyIDs", test_n(2)),
            ErrorLabel::InvalidValue,
            "sh.keyIDs",
            p.at("sh.keyIDs"),
        );
        assert_error(
            &p.with("sh.keyID", test_b(&[0x11; 47])),
            ErrorLabel::Malformed,
            "sh.keyID",
            p.at("sh.keyID"),
        );
    }

    #[test]
    fn ctx_field_negatives_have_exact_positions() {
        let p = parts();
        for (part, field) in [
            ("ctx.domain", "ctx.domain"),
            ("ctx.journal", "ctx.journal"),
            ("ctx.repo", "ctx.repo"),
            ("ctx.targetLog", "ctx.targetLog"),
        ] {
            assert_error(
                &p.with(part, test_d(9)),
                ErrorLabel::ScopeMismatch,
                field,
                p.at(part) + 4,
            );
            assert_error(
                &p.with(part, test_b(&[7; 15])),
                ErrorLabel::Malformed,
                field,
                p.at(part),
            );
        }
        assert_error(
            &p.with("ctx.policyEpoch", test_u(8)),
            ErrorLabel::ScopeMismatch,
            "ctx.policyEpoch",
            p.at("ctx.policyEpoch") + 7,
        );
        assert_error(
            &p.with("ctx.repo", test_b(&[])),
            ErrorLabel::ScopeMismatch,
            "ctx.repo",
            p.at("ctx.repo") + 4,
        );
    }

    #[test]
    fn method_and_route_negatives_have_exact_positions() {
        let p = parts();
        for method in [0u64, 4] {
            assert_error(
                &p.with("method", test_u(method)),
                ErrorLabel::InvalidValue,
                "method",
                p.at("method") + 7,
            );
        }
        assert_error(
            &p.with("method", test_u(2)),
            ErrorLabel::ScopeMismatch,
            "method",
            p.at("method") + 7,
        );

        for route in [
            &b""[..],
            b"v1/repos/change",
            b"/v1//repos/change",
            b"/v1/repos/change/",
            b"/v1/./repos/change",
            b"/v1/../repos/change",
            b"/v1/repos/change?x=1",
            b"/v1/repos/change%20x",
            b"/v1/repos/change#x",
            b"\\v1\\repos\\change",
            b"/v1/repos/ch ange",
            b"/v1/repos/\xff",
        ] {
            assert_error(
                &p.with("route", test_b(route)),
                ErrorLabel::InvalidValue,
                "route",
                p.at("route"),
            );
        }
        assert_error(
            &p.with("route", test_b(b"/v1/repos/other")),
            ErrorLabel::ScopeMismatch,
            "route",
            p.at("route") + 4,
        );
    }

    #[test]
    fn body_token_nonce_and_expiry_negatives_have_exact_positions() {
        let p = parts();
        assert_error(
            &p.with("body.alg", test_b(b"sha1")),
            ErrorLabel::InvalidValue,
            "body.alg",
            p.at("body.alg") + 4,
        );
        assert_error(
            &p.with("body.digest", test_b(&[6; 47])),
            ErrorLabel::Malformed,
            "body.digest",
            p.at("body.digest"),
        );
        assert_error(
            &p.with("body.digest", test_b(&[9; 48])),
            ErrorLabel::ScopeMismatch,
            "body.digest",
            p.at("body.digest") + 4,
        );
        let wide = p
            .with("body.alg", test_b(b"sha512"))
            .with("body.digest", test_b(&[6; 64]));
        assert_error(
            &wide,
            ErrorLabel::ScopeMismatch,
            "body.alg",
            p.at("body.alg") + 4,
        );

        assert_error(
            &p.with("token", test_b(&[7; 15])),
            ErrorLabel::Malformed,
            "token",
            p.at("token"),
        );
        assert_error(
            &p.with("token", test_d(9)),
            ErrorLabel::ScopeMismatch,
            "token",
            p.at("token") + 4,
        );
        let consumed = pins();
        let consumed = Expect {
            token_consumed: true,
            ..consumed
        };
        assert_eq!(
            HttpRequest::decode(&p.bytes(), &consumed),
            Err(error(ErrorLabel::StaleNonce, "token", p.at("token") + 4,))
        );

        assert_error(
            &p.with("nonce", test_b(&[8; 15])),
            ErrorLabel::Malformed,
            "nonce",
            p.at("nonce"),
        );
        let reused = Expect {
            nonce_redeemed: true,
            ..pins()
        };
        assert_eq!(
            HttpRequest::decode(&p.bytes(), &reused),
            Err(error(ErrorLabel::StaleNonce, "nonce", p.at("nonce") + 4,))
        );

        for expires in [999u64, 1_000] {
            assert_error(
                &p.with("expiresMs", test_u(expires)),
                ErrorLabel::StaleNonce,
                "expiresMs",
                p.at("expiresMs") + 7,
            );
        }
    }

    #[test]
    fn zero_rtt_is_never_admitted_as_a_transport() {
        let zero = Expect {
            zero_rtt: true,
            ..pins()
        };
        assert_eq!(
            HttpRequest::decode(&parts().bytes(), &zero),
            Err(error(ErrorLabel::NotEnabled, "tag", 0))
        );
    }

    #[test]
    fn inactive_profile_is_never_admitted() {
        let record = HttpRequest::decode(&parts().bytes(), &pins()).unwrap();
        let inactive = ProfileSet::singleton(Profile::Default);
        let refusal = error(
            ErrorLabel::NotEnabled,
            "sh.profile",
            SH_PROFILE_CONTENT_OFFSET,
        );
        assert_eq!(record.admit(&inactive), Err(refusal.clone()));
        assert_eq!(record.admit(&inactive), Err(refusal));
        assert_eq!(
            record.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
    }

    #[test]
    fn encoder_refuses_noncanonical_public_fields() {
        let p = parts();
        let mut bad_route = expected_record();
        bad_route.route = b"/v1/./x".to_vec();
        assert_eq!(
            bad_route.encode(),
            Err(error(ErrorLabel::InvalidValue, "route", p.at("route")))
        );

        let mut bad_digest = expected_record();
        bad_digest.body.digest = vec![6; 47];
        assert_eq!(
            bad_digest.encode(),
            Err(error(
                ErrorLabel::Malformed,
                "body.digest",
                p.at("body.digest"),
            ))
        );

        let mut bad_header = expected_record();
        bad_header.signed_header.key_ids.push([0x12; 48]);
        assert_eq!(
            bad_header.encode(),
            Err(error(
                ErrorLabel::InvalidValue,
                "sh.keyIDs",
                p.at("sh.keyIDs"),
            ))
        );
    }

    #[test]
    fn domain_error_mapping_uses_the_nearest_refusal_reason() {
        assert_eq!(
            DomainError::from(error(ErrorLabel::UnknownRecord, "tag", 0)),
            DomainError::refused(RefusalReason::MalformedInput)
        );
        assert_eq!(
            DomainError::from(error(ErrorLabel::ScopeMismatch, "ctx.domain", 0)),
            DomainError::refused(RefusalReason::AuthorityDomainMismatch)
        );
        assert_eq!(
            DomainError::from(error(ErrorLabel::ScopeMismatch, "ctx.repo", 0)),
            DomainError::refused(RefusalReason::RepoLogMismatch)
        );
        assert_eq!(
            DomainError::from(error(ErrorLabel::NotEnabled, "sh.profile", 26)),
            DomainError::refused(RefusalReason::CapabilityUnavailable)
        );
    }

    #[test]
    fn refusals_are_deterministic_and_do_not_change_inputs_or_records() {
        let good = parts().bytes();
        let expect = pins();
        let good_before = good.clone();
        let expect_before = expect.clone();
        assert_eq!(
            HttpRequest::decode(&good, &expect),
            HttpRequest::decode(&good, &expect)
        );
        assert_eq!(good, good_before);
        assert_eq!(expect, expect_before);

        let bad = parts().with("method", test_u(0)).bytes();
        let bad_before = bad.clone();
        let first = HttpRequest::decode(&bad, &expect).unwrap_err();
        let second = HttpRequest::decode(&bad, &expect).unwrap_err();
        assert_eq!(first, second);
        assert_eq!(bad, bad_before);
        assert_eq!(expect, expect_before);

        let record = expected_record();
        let record_before = record.clone();
        let inactive = ProfileSet::singleton(Profile::Default);
        let first_refusal = record.admit(&inactive).unwrap_err();
        let second_refusal = record.admit(&inactive).unwrap_err();
        assert_eq!(first_refusal, second_refusal);
        assert_eq!(record, record_before);
    }

    #[test]
    fn every_truncation_length_has_the_exact_prescribed_error() {
        let p = parts();
        let good = p.bytes();
        for cut in 0..good.len() {
            assert_eq!(
                HttpRequest::decode(&good[..cut], &pins()),
                Err(expected_truncation_error(&p, cut)),
                "cut {cut}"
            );
        }
    }

    #[test]
    fn huge_counts_and_lengths_are_refused_before_allocation() {
        let p = parts();
        let count_at = p.at("sh.keyIDs");
        let mut tiny = Vec::new();
        tiny.extend_from_slice(TAG);
        tiny.extend_from_slice(&test_b(b"pqvcs-profile-strict-v1"));
        tiny.extend_from_slice(&test_b(b"ML-DSA-87"));
        tiny.extend_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            HttpRequest::decode(&tiny, &pins()),
            Err(error(ErrorLabel::Malformed, "sh.keyIDs", count_at))
        );

        for part in [
            "sh.profile",
            "sh.algorithm",
            "sh.keyID",
            "ctx.domain",
            "ctx.journal",
            "ctx.repo",
            "ctx.targetLog",
            "route",
            "body.alg",
            "body.digest",
            "token",
            "nonce",
        ] {
            let mut huge_length = p.bytes();
            write_u32(&mut huge_length, p.at(part), u32::MAX);
            assert_eq!(
                HttpRequest::decode(&huge_length, &pins()),
                Err(error(ErrorLabel::Malformed, part, p.at(part))),
                "part {part}"
            );
        }
    }

    #[test]
    fn trailing_byte_is_refused_at_first_unconsumed_byte() {
        let mut trailing = parts().bytes();
        let total = trailing.len();
        trailing.push(0);
        assert_eq!(
            HttpRequest::decode(&trailing, &pins()),
            Err(error(ErrorLabel::TrailingBytes, "trailing", total))
        );
    }
}

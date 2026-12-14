//! Request-authentication anti-replay (task 4.35, requirements 3.4 and 14.1).
//!
//! This boundary sits after [`crate::transport_negotiation`] and before any
//! routing, idempotency-index lookup or application dispatch. It uses the
//! `http-request/v1` codec from task 1.21 for the canonical signed method,
//! route, body, context, token, nonce and expiry comparison. The server-issued
//! challenge token is volatile challenge state: the token is random, but it is
//! meaningful only because the issuing server pinned it to the TLS session,
//! principal signed header, method, route, body and context/epoch. Presenting
//! that token therefore binds the session into the signed payload even though
//! session bytes are not themselves wire fields.
//!
//! Challenge state deliberately does not survive construction of a new
//! [`RequestAuth`]. A process restart models a new challenge issuer, so an
//! exact replayed token is unknown and is refused with HTTP 401 before any
//! storage lookup. The client nonce is different: once a request is admitted,
//! its nonce is redeemed through an immutable no-replace durable record before
//! the request may be dispatched. Recreating the boundary over the same durable
//! storage therefore still rejects a fresh-challenge reuse of that nonce.
//!
//! [`StorageFs`] has no delete operation. A redeemed nonce record is retained
//! past its expiry rather than recycled in place; the expiry remains in the
//! record so an exclusive storage-recovery process outside this core can apply
//! a deployment reclamation policy. This is stricter than the minimum wire
//! requirement and never makes an expired nonce valid again inside this core.
//!
//! Signature verification, signer-role authorization and API-purpose admission
//! are separate verifier responsibilities. This type is the anti-replay and
//! challenge-binding boundary; it must not be treated as proof that a detached
//! signature cryptographically verified.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::cas::ObjectHasher;
use crate::config::Profile;
use crate::encoding::{push_len_prefixed, push_u64};
use crate::error::{BackendError, BackendErrorKind, DomainError, RefusalReason, StorageFailure};
use crate::http_request::{
    canonical_route, BodyId, Ctx, Expect, HttpRequest, Method, SignedHeader, WireError, CTX_ID_LEN,
};
use crate::rec_codec::Reader;
use crate::seams::{Entropy, EntropyError};
use crate::storage::{StorageFs, StoragePath};

/// Width of the opaque session binding supplied by the transport adapter.
///
/// A TLS 1.3 adapter should use a fixed-width exporter or transcript binding
/// reduced to this width by the adapter's approved derivation. The core treats
/// the bytes as opaque and never interprets them as a resumable session ticket.
pub const SESSION_BINDING_LEN: usize = 16;
/// HTTP status for request-authentication refusals.
pub const REQUEST_AUTH_UNAUTHORIZED_STATUS: u16 = 401;
/// HTTP status for storage or entropy unavailability.
pub const REQUEST_AUTH_UNAVAILABLE_STATUS: u16 = 503;
/// HTTP status for durable-state integrity or issuer-side invariant failures.
pub const REQUEST_AUTH_INTERNAL_STATUS: u16 = 500;
/// HTTP status for an altered payload presented with an already-consumed token.
pub const REQUEST_AUTH_TOKEN_PAYLOAD_MISMATCH_STATUS: u16 = 422;

const NONCE_KEY_TAG: &[u8] = b"pqvcs/request-auth/nonce-key/v1\0";
const NONCE_SCOPE_TAG: &[u8] = b"pqvcs/request-auth/nonce-scope/v1\0";
const NONCE_RECORD_TAG: &[u8] = b"pqvcs/request-auth/nonce/v1\0";
const NONCE_READ_CHUNK_BYTES: usize = 128;
const MAX_NONCE_SCOPE_BYTES: usize = 512;
const MAX_NONCE_RECORD_BYTES: usize = 1024;

/// Opaque fixed-width binding for the exact TLS session carrying a request.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionBinding([u8; SESSION_BINDING_LEN]);

impl SessionBinding {
    /// Length in bytes.
    pub const LEN: usize = SESSION_BINDING_LEN;

    /// Wraps exactly the fixed-width session-binding bytes.
    pub const fn from_array(bytes: [u8; SESSION_BINDING_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.len() != Self::LEN {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        }
        let mut out = [0u8; SESSION_BINDING_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Deterministically constructs a binding from a small integer. This is
    /// useful for tests and simulations; production adapters supply TLS
    /// exporter or transcript-binding bytes.
    pub const fn from_u64(value: u64) -> Self {
        Self((value as u128).to_be_bytes())
    }

    /// Borrows the opaque bytes.
    pub const fn as_bytes(&self) -> &[u8; SESSION_BINDING_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal form for deterministic diagnostics.
    pub fn hex(self) -> String {
        crate::id::hex_lower(&self.0)
    }
}

impl fmt::Debug for SessionBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionBinding({})", self.hex())
    }
}

/// The complete server-side challenge binding.
///
/// `ctx.policy_epoch` is the epoch pin required by the wire row. `signer` is
/// the exact signed-header shape and component-key principal expected on this
/// session. `method`, `route` and `body` are the canonical request properties
/// for which the challenge was minted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeBinding {
    /// Request context, including the policy epoch.
    pub ctx: Ctx,
    /// Opaque TLS session binding.
    pub session: SessionBinding,
    /// Exact principal signed header expected in the canonical payload.
    pub signer: SignedHeader,
    /// Canonical HTTP method.
    pub method: Method,
    /// Canonical ASCII route.
    pub route: Vec<u8>,
    /// Digest of the exact request entity, including an empty entity.
    pub body: BodyId,
}

impl ChallengeBinding {
    /// Constructs a binding after validating the server-side canonical shape.
    pub fn new(
        ctx: Ctx,
        session: SessionBinding,
        signer: SignedHeader,
        method: Method,
        route: Vec<u8>,
        body: BodyId,
    ) -> Result<Self, DomainError> {
        let binding = Self {
            ctx,
            session,
            signer,
            method,
            route,
            body,
        };
        if valid_binding(&binding) {
            Ok(binding)
        } else {
            Err(DomainError::refused(RefusalReason::MalformedInput))
        }
    }
}

/// A freshly minted one-use challenge token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuedChallenge {
    token: [u8; CTX_ID_LEN],
    expires_ms: u64,
}

impl IssuedChallenge {
    /// Server one-use challenge token.
    pub const fn token(self) -> [u8; CTX_ID_LEN] {
        self.token
    }

    /// Latest admitted request expiry in milliseconds since the Unix epoch.
    pub const fn expires_ms(self) -> u64 {
        self.expires_ms
    }
}

/// Request facts supplied by the transport and HTTP adapter.
///
/// `presented_token` is only the lookup hint for volatile challenge state; it
/// is not trusted as authentication evidence. The signed payload must repeat
/// the same token canonically and is decoded against the pinned binding before
/// any nonce is redeemed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestAuthInput {
    /// Operation context selected before dispatch.
    pub ctx: Ctx,
    /// Binding of the TLS session carrying this request.
    pub session: SessionBinding,
    /// Actual HTTP method.
    pub method: Method,
    /// Actual canonical ASCII route.
    pub route: Vec<u8>,
    /// Digest of the actual request entity.
    pub body: BodyId,
    /// Challenge token presented with the request.
    pub presented_token: [u8; CTX_ID_LEN],
    /// Verification time in milliseconds since the Unix epoch.
    pub now_ms: u64,
    /// Whether the request arrived as early data. Early data is refused before lookup.
    pub zero_rtt: bool,
}

/// Deterministic request-authentication and anti-replay errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestAuthError {
    /// The caller tried to mint a malformed or non-canonical challenge binding.
    MalformedBinding,
    /// Entropy produced a token that already names a live challenge.
    ChallengeCollision,
    /// No live challenge exists for the presented token in this issuer epoch.
    UnknownChallenge,
    /// The challenge or request expiry has passed.
    ChallengeExpired,
    /// The request arrived as TLS early data.
    EarlyData,
    /// A transport or request fact differs from the challenge binding.
    BindingMismatch(&'static str),
    /// The canonical `http-request/v1` bytes were refused.
    Wire(WireError),
    /// The signed payload's principal header differs from the challenge binding.
    PrincipalMismatch,
    /// The payload asks for nonce retention beyond the minted challenge expiry.
    ExpiryBeyondChallenge,
    /// The exact payload was presented again after its token was consumed.
    TokenConsumed,
    /// Different payload bytes were presented with an already-consumed token.
    ResentTokenPayloadMismatch,
    /// The client nonce was already redeemed in its principal/context scope.
    NonceReused,
    /// Durable nonce bytes are malformed or do not match their content key.
    NonceStoreCorrupted,
    /// Durable storage failed.
    Storage(StorageFailure),
    /// The entropy seam failed while minting a challenge.
    Entropy(EntropyError),
}

impl RequestAuthError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedBinding => "ERR_AUTH_MALFORMED_BINDING",
            Self::ChallengeCollision => "ERR_AUTH_CHALLENGE_COLLISION",
            Self::UnknownChallenge => "ERR_AUTH_UNKNOWN_CHALLENGE",
            Self::ChallengeExpired => "ERR_AUTH_CHALLENGE_EXPIRED",
            Self::EarlyData => "ERR_AUTH_EARLY_DATA",
            Self::BindingMismatch(_) => "ERR_AUTH_BINDING_MISMATCH",
            Self::Wire(_) => "ERR_AUTH_WIRE",
            Self::PrincipalMismatch => "ERR_AUTH_PRINCIPAL_MISMATCH",
            Self::ExpiryBeyondChallenge => "ERR_AUTH_EXPIRY_BEYOND_CHALLENGE",
            Self::TokenConsumed => "ERR_AUTH_TOKEN_CONSUMED",
            Self::ResentTokenPayloadMismatch => "ERR_AUTH_RESENT_TOKEN_PAYLOAD_MISMATCH",
            Self::NonceReused => "ERR_AUTH_NONCE_REUSED",
            Self::NonceStoreCorrupted => "ERR_AUTH_NONCE_STORE_CORRUPTED",
            Self::Storage(failure) => failure.code(),
            Self::Entropy(error) => error.code(),
        }
    }

    /// HTTP status an adapter should return for this failure.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::MalformedBinding | Self::ChallengeCollision | Self::NonceStoreCorrupted => {
                REQUEST_AUTH_INTERNAL_STATUS
            }
            Self::Storage(_) | Self::Entropy(_) => REQUEST_AUTH_UNAVAILABLE_STATUS,
            Self::ResentTokenPayloadMismatch => REQUEST_AUTH_TOKEN_PAYLOAD_MISMATCH_STATUS,
            Self::UnknownChallenge
            | Self::ChallengeExpired
            | Self::EarlyData
            | Self::BindingMismatch(_)
            | Self::Wire(_)
            | Self::PrincipalMismatch
            | Self::ExpiryBeyondChallenge
            | Self::TokenConsumed
            | Self::NonceReused => REQUEST_AUTH_UNAUTHORIZED_STATUS,
        }
    }

    /// Whether this is an authentication refusal mapped to HTTP 401.
    pub fn is_unauthorized(&self) -> bool {
        self.http_status() == REQUEST_AUTH_UNAUTHORIZED_STATUS
    }
}

impl fmt::Display for RequestAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BindingMismatch(field) => write!(f, "{} in {field}", self.code()),
            Self::Wire(error) => write!(f, "{}: {error}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}

impl Error for RequestAuthError {}

impl From<StorageFailure> for RequestAuthError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}

impl From<EntropyError> for RequestAuthError {
    fn from(value: EntropyError) -> Self {
        Self::Entropy(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingChallenge {
    binding: ChallengeBinding,
    expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConsumedChallenge {
    binding: ChallengeBinding,
    expires_ms: u64,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChallengeState {
    Pending(PendingChallenge),
    Consumed(ConsumedChallenge),
}

/// Volatile challenge issuer plus durable one-use nonce redemption state.
///
/// Challenge state is in memory by design. Reconstructing this type is the
/// restart boundary: no old challenge is trusted, while the same [`StorageFs`]
/// content continues to prove which client nonces were already redeemed. A
/// consumed token remains in memory until its expiry so an exact resend can be
/// distinguished from altered payload bytes (HTTP 401 versus 422) without a
/// durable lookup; after reconstruction both forms are unknown challenges and
/// are refused before storage access.
#[derive(Debug, Clone)]
pub struct RequestAuth<S, H> {
    storage: S,
    hasher: H,
    challenges: BTreeMap<[u8; CTX_ID_LEN], ChallengeState>,
}

impl<S, H> RequestAuth<S, H> {
    /// Creates an issuer with no live challenges over `storage`.
    pub fn new(storage: S, hasher: H) -> Self {
        Self {
            storage,
            hasher,
            challenges: BTreeMap::new(),
        }
    }

    /// Borrows the durable storage adapter.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows the durable storage adapter.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Borrows the path-key hasher.
    pub const fn hasher(&self) -> &H {
        &self.hasher
    }

    /// Number of live volatile challenges. This is inspection evidence only.
    pub fn live_challenge_count(&self) -> usize {
        self.challenges.len()
    }

    /// Mints a fresh random one-use challenge for `binding`.
    ///
    /// `expires_ms` is both the challenge expiry and the maximum `expiresMs`
    /// admitted in the signed request. A collision is reported rather than
    /// replacing or reusing the live token; the caller may mint again.
    pub fn mint_challenge<E>(
        &mut self,
        binding: ChallengeBinding,
        expires_ms: u64,
        entropy: &mut E,
    ) -> Result<IssuedChallenge, RequestAuthError>
    where
        E: Entropy + ?Sized,
    {
        if !valid_binding(&binding) {
            return Err(RequestAuthError::MalformedBinding);
        }
        let mut token = [0u8; CTX_ID_LEN];
        entropy.fill(&mut token)?;
        if self.challenges.contains_key(&token) {
            return Err(RequestAuthError::ChallengeCollision);
        }
        self.challenges.insert(
            token,
            ChallengeState::Pending(PendingChallenge {
                binding,
                expires_ms,
            }),
        );
        Ok(IssuedChallenge { token, expires_ms })
    }
}

impl<S, H> RequestAuth<S, H>
where
    S: StorageFs,
    H: ObjectHasher,
{
    /// Authenticates canonical request bytes and atomically redeems their nonce.
    ///
    /// A successful return means the payload decoded exactly against the
    /// challenge's canonical signed method, route, body, context, token and
    /// expiry pins, the principal header matched the session binding, and the
    /// nonce redemption record completed directory synchronization. The caller
    /// may proceed to signature verification, authorization, idempotency-index
    /// lookup and dispatch. Authentication refusals are mapped to HTTP 401,
    /// except that different payload bytes presented with a consumed token are
    /// the wire table's payload-mismatch conflict and map to HTTP 422.
    pub fn authenticate(
        &mut self,
        input: &RequestAuthInput,
        payload: &[u8],
    ) -> Result<HttpRequest, RequestAuthError> {
        if input.zero_rtt {
            return Err(RequestAuthError::EarlyData);
        }
        let Some(state) = self.challenges.get(&input.presented_token).cloned() else {
            return Err(RequestAuthError::UnknownChallenge);
        };
        let (binding, expires_ms) = match &state {
            ChallengeState::Pending(pending) => (&pending.binding, pending.expires_ms),
            ChallengeState::Consumed(consumed) => (&consumed.binding, consumed.expires_ms),
        };
        if expires_ms <= input.now_ms {
            self.challenges.remove(&input.presented_token);
            return Err(RequestAuthError::ChallengeExpired);
        }
        validate_input_binding(binding, input)?;

        let pending = match state {
            ChallengeState::Pending(pending) => pending,
            ChallengeState::Consumed(consumed) => {
                return if payload == consumed.payload {
                    Err(RequestAuthError::TokenConsumed)
                } else {
                    Err(RequestAuthError::ResentTokenPayloadMismatch)
                };
            }
        };

        let expect = Expect {
            ctx: pending.binding.ctx,
            method: pending.binding.method,
            route: pending.binding.route.clone(),
            body: pending.binding.body.clone(),
            token: input.presented_token,
            token_consumed: false,
            nonce_redeemed: false,
            now_ms: input.now_ms,
            zero_rtt: false,
        };
        let request = HttpRequest::decode(payload, &expect).map_err(RequestAuthError::Wire)?;
        if request.signed_header != pending.binding.signer {
            return Err(RequestAuthError::PrincipalMismatch);
        }
        if request.expires_ms > pending.expires_ms {
            return Err(RequestAuthError::ExpiryBeyondChallenge);
        }

        self.redeem_nonce(&request)?;
        self.challenges.insert(
            input.presented_token,
            ChallengeState::Consumed(ConsumedChallenge {
                binding: pending.binding,
                expires_ms: pending.expires_ms,
                payload: payload.to_vec(),
            }),
        );
        Ok(request)
    }

    fn redeem_nonce(&mut self, request: &HttpRequest) -> Result<(), RequestAuthError> {
        let scope = encode_nonce_scope(&request.signed_header, &request.ctx)?;
        let path = self.nonce_path(&scope, &request.nonce)?;
        if self.redeemed_exists(&path, &scope, &request.nonce)? {
            // Completing the directory sync is required even for a refusal.
            // Otherwise an unconfirmed crash-time marker could be lost by the
            // next restart and the same nonce admitted later.
            self.storage.sync_dir(&path.parent())?;
            return Err(RequestAuthError::NonceReused);
        }

        let record = encode_nonce_record(&scope, &request.nonce, request.expires_ms)?;
        match self.storage.create_exclusive(&path, &record) {
            Ok(()) => {
                self.storage.sync_dir(&path.parent())?;
                Ok(())
            }
            Err(StorageFailure::AlreadyExists) => {
                if !self.redeemed_exists(&path, &scope, &request.nonce)? {
                    return Err(RequestAuthError::NonceStoreCorrupted);
                }
                self.storage.sync_dir(&path.parent())?;
                Err(RequestAuthError::NonceReused)
            }
            Err(failure) => Err(RequestAuthError::Storage(failure)),
        }
    }

    fn nonce_path(
        &self,
        scope: &[u8],
        nonce: &[u8; CTX_ID_LEN],
    ) -> Result<StoragePath, RequestAuthError> {
        let preimage = tagged_bytes(NONCE_KEY_TAG, &[scope, nonce])?;
        let digest = self.hasher.digest(&preimage);
        let mut encoded = String::from("request-auth/nonce/");
        encoded.push_str(&digest.hex());
        StoragePath::parse(encoded.as_bytes()).map_err(|_| RequestAuthError::NonceStoreCorrupted)
    }

    fn redeemed_exists(
        &mut self,
        path: &StoragePath,
        scope: &[u8],
        nonce: &[u8; CTX_ID_LEN],
    ) -> Result<bool, RequestAuthError> {
        let bytes = match self.read_bounded_record(path) {
            Ok(bytes) => bytes,
            Err(RequestAuthError::Storage(StorageFailure::NotFound)) => return Ok(false),
            Err(error) => return Err(error),
        };
        let (stored_scope, stored_nonce, _) = decode_nonce_record(&bytes)?;
        if stored_scope == scope && stored_nonce == *nonce {
            Ok(true)
        } else {
            Err(RequestAuthError::NonceStoreCorrupted)
        }
    }

    fn read_bounded_record(&mut self, path: &StoragePath) -> Result<Vec<u8>, RequestAuthError> {
        let mut bytes = Vec::new();
        let mut offset = 0u64;
        let mut chunk = [0u8; NONCE_READ_CHUNK_BYTES];
        loop {
            let count = self.storage.read_at(path, offset, &mut chunk)?;
            if count > chunk.len() {
                return Err(storage_protocol_violation());
            }
            if count == 0 {
                return Ok(bytes);
            }
            let next_len = bytes
                .len()
                .checked_add(count)
                .ok_or(RequestAuthError::NonceStoreCorrupted)?;
            if next_len > MAX_NONCE_RECORD_BYTES {
                return Err(RequestAuthError::NonceStoreCorrupted);
            }
            let Some(source) = chunk.get(..count) else {
                return Err(storage_protocol_violation());
            };
            bytes.extend_from_slice(source);
            let count_u64 = u64::try_from(count).map_err(|_| storage_protocol_violation())?;
            offset = offset
                .checked_add(count_u64)
                .ok_or_else(storage_protocol_violation)?;
            if count < chunk.len() {
                return Ok(bytes);
            }
        }
    }
}

fn validate_input_binding(
    binding: &ChallengeBinding,
    input: &RequestAuthInput,
) -> Result<(), RequestAuthError> {
    if binding.ctx != input.ctx {
        return Err(RequestAuthError::BindingMismatch("ctx"));
    }
    if binding.session != input.session {
        return Err(RequestAuthError::BindingMismatch("session"));
    }
    if binding.method != input.method {
        return Err(RequestAuthError::BindingMismatch("method"));
    }
    if binding.route != input.route {
        return Err(RequestAuthError::BindingMismatch("route"));
    }
    if binding.body != input.body {
        return Err(RequestAuthError::BindingMismatch("body"));
    }
    Ok(())
}

fn valid_binding(binding: &ChallengeBinding) -> bool {
    canonical_route(&binding.route)
        && binding.body.digest.len() == binding.body.algorithm.digest_len()
        && valid_signed_header(&binding.signer)
}

fn valid_signed_header(header: &SignedHeader) -> bool {
    if header.algorithm.profile() != header.profile {
        return false;
    }
    let expected_count = match header.profile {
        Profile::Strict => 1,
        Profile::Default => 2,
    };
    if header.key_ids.len() != expected_count {
        return false;
    }
    let mut previous = None;
    for key_id in &header.key_ids {
        if previous == Some(*key_id) {
            return false;
        }
        previous = Some(*key_id);
    }
    true
}

fn tagged_bytes(tag: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>, RequestAuthError> {
    let mut out = Vec::new();
    out.extend_from_slice(tag);
    for field in fields {
        push_len_prefixed(&mut out, field).map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    }
    Ok(out)
}

fn encode_nonce_scope(header: &SignedHeader, ctx: &Ctx) -> Result<Vec<u8>, RequestAuthError> {
    let mut out = Vec::new();
    out.extend_from_slice(NONCE_SCOPE_TAG);
    let profile = match header.profile {
        Profile::Default => b"pqvcs-profile-default-v1".as_slice(),
        Profile::Strict => b"pqvcs-profile-strict-v1".as_slice(),
    };
    push_len_prefixed(&mut out, profile).map_err(|_| RequestAuthError::MalformedBinding)?;
    push_len_prefixed(&mut out, header.algorithm.id())
        .map_err(|_| RequestAuthError::MalformedBinding)?;
    let key_count =
        u64::try_from(header.key_ids.len()).map_err(|_| RequestAuthError::MalformedBinding)?;
    push_u64(&mut out, key_count);
    for key_id in &header.key_ids {
        push_len_prefixed(&mut out, key_id).map_err(|_| RequestAuthError::MalformedBinding)?;
    }
    push_len_prefixed(&mut out, &ctx.domain).map_err(|_| RequestAuthError::MalformedBinding)?;
    push_len_prefixed(&mut out, &ctx.journal).map_err(|_| RequestAuthError::MalformedBinding)?;
    let empty_repo = &[][..];
    let repo = ctx.repo.as_ref().map_or(empty_repo, |repo| &repo[..]);
    push_len_prefixed(&mut out, repo).map_err(|_| RequestAuthError::MalformedBinding)?;
    push_len_prefixed(&mut out, &ctx.target_log).map_err(|_| RequestAuthError::MalformedBinding)?;
    push_u64(&mut out, ctx.policy_epoch);
    Ok(out)
}

fn encode_nonce_record(
    scope: &[u8],
    nonce: &[u8; CTX_ID_LEN],
    expires_ms: u64,
) -> Result<Vec<u8>, RequestAuthError> {
    let mut out = Vec::new();
    out.extend_from_slice(NONCE_RECORD_TAG);
    push_len_prefixed(&mut out, scope).map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    push_len_prefixed(&mut out, nonce).map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    push_u64(&mut out, expires_ms);
    Ok(out)
}

fn decode_nonce_record(bytes: &[u8]) -> Result<(Vec<u8>, [u8; CTX_ID_LEN], u64), RequestAuthError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(NONCE_RECORD_TAG)
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    let scope = reader
        .b_max(MAX_NONCE_SCOPE_BYTES)
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    let nonce = reader
        .d()
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    let expires_ms = reader
        .u64()
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    reader
        .finish()
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    Ok((scope.bytes.to_vec(), nonce, expires_ms))
}

fn storage_protocol_violation() -> RequestAuthError {
    RequestAuthError::Storage(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::ProtocolViolation,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_request::{HashAlgorithm, SignatureAlgorithm};

    fn signer(fill: u8) -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: crate::http_request::SignatureAlgorithm::MlDsa87,
            key_ids: vec![[fill; 48]],
        }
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

    fn binding() -> ChallengeBinding {
        ChallengeBinding::new(
            ctx(),
            SessionBinding::from_u64(9),
            signer(0x11),
            Method::Post,
            b"/v1/repos/change".to_vec(),
            body(),
        )
        .expect("valid binding")
    }

    #[test]
    fn nonce_scope_is_exact_and_changes_with_principal_or_epoch() {
        let header = signer(0x11);
        let first = encode_nonce_scope(&header, &ctx()).expect("scope");
        assert_eq!(first, encode_nonce_scope(&header, &ctx()).expect("scope"));

        let other_header = signer(0x12);
        assert_ne!(
            first,
            encode_nonce_scope(&other_header, &ctx()).expect("scope")
        );
        let mut other_ctx = ctx();
        other_ctx.policy_epoch = 8;
        assert_ne!(
            first,
            encode_nonce_scope(&header, &other_ctx).expect("scope")
        );
        let mut domain_ctx = ctx();
        domain_ctx.repo = None;
        assert_ne!(
            first,
            encode_nonce_scope(&header, &domain_ctx).expect("scope")
        );
    }

    #[test]
    fn nonce_record_roundtrip_is_exact_and_malformed_bytes_fail_closed() {
        let scope = encode_nonce_scope(&signer(0x11), &ctx()).expect("scope");
        let encoded = encode_nonce_record(&scope, &[8; 16], 2_000).expect("record");
        let (decoded_scope, decoded_nonce, decoded_expiry) =
            decode_nonce_record(&encoded).expect("decode");
        assert_eq!(decoded_scope, scope);
        assert_eq!(decoded_nonce, [8; 16]);
        assert_eq!(decoded_expiry, 2_000);

        assert_eq!(
            decode_nonce_record(b""),
            Err(RequestAuthError::NonceStoreCorrupted)
        );
        let mut truncated = encoded.clone();
        truncated.pop();
        assert_eq!(
            decode_nonce_record(&truncated),
            Err(RequestAuthError::NonceStoreCorrupted)
        );
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            decode_nonce_record(&trailing),
            Err(RequestAuthError::NonceStoreCorrupted)
        );
    }

    #[test]
    fn binding_validation_refuses_bad_route_body_and_signed_header_shape() {
        let good = binding();
        assert!(valid_binding(&good));

        let mut bad_route = good.clone();
        bad_route.route = b"/v1/./change".to_vec();
        assert!(!valid_binding(&bad_route));
        assert_eq!(
            ChallengeBinding::new(
                ctx(),
                SessionBinding::from_u64(9),
                signer(0x11),
                Method::Post,
                bad_route.route.clone(),
                body(),
            ),
            Err(DomainError::refused(RefusalReason::MalformedInput))
        );

        let mut bad_body = good.clone();
        bad_body.body.digest.pop();
        assert!(!valid_binding(&bad_body));

        let mut bad_header = good.clone();
        bad_header.signer.key_ids.push([0x12; 48]);
        assert!(!valid_binding(&bad_header));

        let mut wrong_profile = good;
        wrong_profile.signer.algorithm = SignatureAlgorithm::CompositeMlDsa87EcdsaP384;
        assert!(!valid_binding(&wrong_profile));
    }

    #[test]
    fn authentication_error_statuses_are_stable() {
        assert_eq!(
            RequestAuthError::UnknownChallenge.http_status(),
            REQUEST_AUTH_UNAUTHORIZED_STATUS
        );
        assert!(RequestAuthError::NonceReused.is_unauthorized());
        assert_eq!(
            RequestAuthError::NonceReused.code(),
            "ERR_AUTH_NONCE_REUSED"
        );
        assert_eq!(
            RequestAuthError::Storage(StorageFailure::NotFound).http_status(),
            REQUEST_AUTH_UNAVAILABLE_STATUS
        );
        assert_eq!(
            RequestAuthError::NonceStoreCorrupted.http_status(),
            REQUEST_AUTH_INTERNAL_STATUS
        );
    }

    #[test]
    fn session_binding_requires_exact_width() {
        assert_eq!(
            SessionBinding::from_slice(b"short"),
            Err(DomainError::refused(RefusalReason::MalformedInput))
        );
        let session = SessionBinding::from_u64(4);
        assert_eq!(session.as_bytes()[15], 4);
        assert_eq!(SessionBinding::from_slice(session.as_bytes()), Ok(session));
    }
}

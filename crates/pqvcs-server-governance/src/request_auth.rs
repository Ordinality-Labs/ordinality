//! Request-authentication anti-replay (task 4.35, requirements 3.4 and 14.1).
//!
//! The boundary uses `http-request/v1` to pin the canonical method, route,
//! body, context, token, nonce and expiry, while volatile server challenge
//! state pins the exact transport session. Reconstructing [`RequestAuth`] is
//! the restart boundary: old challenge tokens fail before durable storage
//! access. Redeemed client nonces are durable, so nonce reuse is still rejected when
//! a new issuer uses the same [`StorageFs`].
//! Caller timestamps do not authorize deletion of replay evidence. Each
//! redeemed `(scope, nonce)` key is published once as an immutable
//! [`PublishMode::NoReplace`] object.
//!
//! Detached signature verification is injected and runs before nonce
//! redemption or challenge consumption. Signer-role authorization and
//! API-purpose admission remain separate verifier responsibilities.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use pqvcs_server_error::error::{
    BackendError, BackendErrorKind, DomainError, RefusalReason, StorageFailure,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::Reader;
use pqvcs_server_foundation::seams::{Entropy, EntropyError};
use pqvcs_server_foundation::storage::{PublishMode, StorageFs, StoragePath};
use pqvcs_server_foundation::wire::profile_id;
use pqvcs_server_identity::certificate_lifecycle::SignatureVerificationRefusal;
use pqvcs_server_identity::encoding::{push_len_prefixed, push_u64};
use pqvcs_server_identity::http_request::{
    canonical_route, valid_signed_header_shape, BodyId, Ctx, Expect, HttpRequest, Method,
    SignedHeader, WireError, CTX_ID_LEN,
};
use pqvcs_server_ops::cas::ObjectHasher;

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

const NONCE_KEY_TAG: &[u8] = b"pqvcs/request-auth/nonce-key/v3\0";
const NONCE_SCOPE_TAG: &[u8] = b"pqvcs/request-auth/nonce-scope/v1\0";
const NONCE_ENTRY_TAG: &[u8] = b"pqvcs/request-auth/nonce-entry/v1\0";
const NONCE_READ_CHUNK_BYTES: usize = 4_096;
const MAX_NONCE_SCOPE_BYTES: usize = 512;
#[doc(hidden)]
pub const MAX_NONCE_ENTRY_BYTES: usize = 1_024;
#[doc(hidden)]
pub const MAX_LIVE_CHALLENGES: usize = 1_024;
#[doc(hidden)]
pub const MAX_CHALLENGE_LIFETIME_MS: u64 = 5 * 60 * 1_000;
const MAX_REQUEST_AUTH_PAYLOAD_BYTES: usize = 4_096;
const MAX_CHALLENGE_ROUTE_BYTES: usize = 1_024;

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

    /// Borrows the opaque bytes.
    pub const fn as_bytes(&self) -> &[u8; SESSION_BINDING_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal form for deterministic diagnostics.
    pub fn hex(self) -> String {
        pqvcs_server_foundation::id::hex_lower(&self.0)
    }
}

impl fmt::Debug for SessionBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionBinding({})", self.hex())
    }
}

/// Injected verification of one detached request signature.
///
/// Implementations must be pure verification: no network, clock access or
/// state mutation. `canonical_payload` is the exact signed byte input and
/// `request` is its decoded form. The detached signature package is opaque to
/// this boundary because its format belongs to the request-signature verifier.
pub trait RequestSignatureVerifier: fmt::Debug {
    /// Verifies `detached_signature` over `canonical_payload` for `request`.
    fn verify_request_signature(
        &self,
        request: &HttpRequest,
        canonical_payload: &[u8],
        detached_signature: &[u8],
    ) -> Result<(), SignatureVerificationRefusal>;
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
    /// The signed request exceeds the bounded canonical payload size.
    PayloadTooLarge,
    /// A transport or request fact differs from the challenge binding.
    BindingMismatch(&'static str),
    /// The canonical `http-request/v1` bytes were refused.
    Wire(WireError),
    /// The detached request signature did not verify.
    Signature(SignatureVerificationRefusal),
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
    /// The principal's bounded durable nonce budget is exhausted.
    NonceCapacityExceeded,
    /// The issuer's bounded live challenge budget is exhausted.
    ChallengeBudgetExceeded,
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
            Self::PayloadTooLarge => "ERR_AUTH_PAYLOAD_TOO_LARGE",
            Self::BindingMismatch(_) => "ERR_AUTH_BINDING_MISMATCH",
            Self::Wire(_) => "ERR_AUTH_WIRE",
            Self::Signature(SignatureVerificationRefusal::UnsupportedAlgorithm) => {
                "ERR_AUTH_SIGNATURE_UNSUPPORTED_ALGORITHM"
            }
            Self::Signature(SignatureVerificationRefusal::Malformed) => {
                "ERR_AUTH_SIGNATURE_MALFORMED"
            }
            Self::Signature(SignatureVerificationRefusal::Invalid) => "ERR_AUTH_SIGNATURE_INVALID",
            Self::PrincipalMismatch => "ERR_AUTH_PRINCIPAL_MISMATCH",
            Self::ExpiryBeyondChallenge => "ERR_AUTH_EXPIRY_BEYOND_CHALLENGE",
            Self::TokenConsumed => "ERR_AUTH_TOKEN_CONSUMED",
            Self::ResentTokenPayloadMismatch => "ERR_AUTH_RESENT_TOKEN_PAYLOAD_MISMATCH",
            Self::NonceReused => "ERR_AUTH_NONCE_REUSED",
            Self::NonceCapacityExceeded => "ERR_AUTH_NONCE_CAPACITY_EXCEEDED",
            Self::ChallengeBudgetExceeded => "ERR_AUTH_CHALLENGE_BUDGET_EXCEEDED",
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
            Self::Storage(_)
            | Self::Entropy(_)
            | Self::NonceCapacityExceeded
            | Self::ChallengeBudgetExceeded => REQUEST_AUTH_UNAVAILABLE_STATUS,
            Self::ResentTokenPayloadMismatch => REQUEST_AUTH_TOKEN_PAYLOAD_MISMATCH_STATUS,
            Self::UnknownChallenge
            | Self::ChallengeExpired
            | Self::EarlyData
            | Self::PayloadTooLarge
            | Self::BindingMismatch(_)
            | Self::Wire(_)
            | Self::Signature(_)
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
#[doc(hidden)]
pub struct PendingChallenge {
    binding: ChallengeBinding,
    expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ConsumedChallenge {
    binding: ChallengeBinding,
    expires_ms: u64,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ChallengeState {
    Pending(PendingChallenge),
    Consumed(ConsumedChallenge),
}

impl ChallengeState {
    #[doc(hidden)]
    pub fn expires_ms(&self) -> u64 {
        match self {
            Self::Pending(pending) => pending.expires_ms,
            Self::Consumed(consumed) => consumed.expires_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct NonceKey {
    #[doc(hidden)]
    pub scope: Vec<u8>,
    #[doc(hidden)]
    pub nonce: [u8; CTX_ID_LEN],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingNonceSync {
    key: NonceKey,
    redemption_id: [u8; CTX_ID_LEN],
    payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct NonceRecord {
    #[doc(hidden)]
    pub expires_ms: u64,
    #[doc(hidden)]
    pub redemption_id: [u8; CTX_ID_LEN],
}

/// Volatile challenge issuer plus durable one-use nonce redemption state.
///
/// Challenge state is in memory by design. Reconstructing this type is the
/// restart boundary: no old challenge is trusted, while the same [`StorageFs`]
/// content continues to prove which client nonces were already redeemed. A
/// consumed token remains in memory until its expiry so an exact resend can be
/// distinguished from altered payload bytes (HTTP 401 versus 422) without a
/// durable lookup. Minting and authentication sweep expired challenge entries
/// using caller-supplied time. After reconstruction both forms are unknown
/// challenges and are refused before storage access. Durable nonce evidence is
/// retained permanently in immutable per-nonce [`PublishMode::NoReplace`]
/// objects.
///
///
/// This type is deliberately not `Clone`: copies would split one-use challenge
/// consumption state. Share one issuer behind the caller's synchronization
/// boundary instead.
#[derive(Debug)]
pub struct RequestAuth<S, H> {
    storage: S,
    hasher: H,
    #[doc(hidden)]
    pub challenges: BTreeMap<[u8; CTX_ID_LEN], ChallengeState>,
    #[doc(hidden)]
    pub challenge_expiry: BTreeMap<u64, BTreeSet<[u8; CTX_ID_LEN]>>,
    pending_nonce_syncs: BTreeMap<[u8; CTX_ID_LEN], PendingNonceSync>,
    nonce_read_chunk_bytes: usize,
}

impl<S, H> RequestAuth<S, H> {
    /// Creates an issuer with no live challenges over `storage`.
    pub fn new(storage: S, hasher: H) -> Self {
        Self {
            storage,
            hasher,
            challenges: BTreeMap::new(),
            challenge_expiry: BTreeMap::new(),
            pending_nonce_syncs: BTreeMap::new(),
            nonce_read_chunk_bytes: NONCE_READ_CHUNK_BYTES,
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

    fn prune_expired(&mut self, now_ms: u64) {
        let Some((oldest_expiry, _)) = self.challenge_expiry.first_key_value() else {
            return;
        };
        if *oldest_expiry > now_ms {
            return;
        }
        let live = if let Some(first_live) = now_ms.checked_add(1) {
            self.challenge_expiry.split_off(&first_live)
        } else {
            BTreeMap::new()
        };
        let expired = std::mem::replace(&mut self.challenge_expiry, live);
        for (_, tokens) in expired {
            for token in tokens {
                self.challenges.remove(&token);
                self.pending_nonce_syncs.remove(&token);
            }
        }
    }

    /// Mints a fresh random one-use challenge for `binding`.
    ///
    /// `expires_ms` is both the challenge expiry and the maximum `expiresMs`
    /// admitted in the signed request. `now_ms` is the caller-supplied minting
    /// time and is also used to sweep expired volatile state. A collision is
    /// reported rather than replacing or reusing the live token; the caller may
    /// mint again.
    pub fn mint_challenge<E>(
        &mut self,
        binding: ChallengeBinding,
        expires_ms: u64,
        now_ms: u64,
        entropy: &mut E,
    ) -> Result<IssuedChallenge, RequestAuthError>
    where
        E: Entropy + ?Sized,
    {
        if !valid_binding(&binding) {
            return Err(RequestAuthError::MalformedBinding);
        }
        self.prune_expired(now_ms);
        if expires_ms <= now_ms {
            return Err(RequestAuthError::ChallengeExpired);
        }
        if expires_ms.saturating_sub(now_ms) > MAX_CHALLENGE_LIFETIME_MS {
            return Err(RequestAuthError::ChallengeExpired);
        }
        if self.challenges.len() >= MAX_LIVE_CHALLENGES {
            return Err(RequestAuthError::ChallengeBudgetExceeded);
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
        self.challenge_expiry
            .entry(expires_ms)
            .or_default()
            .insert(token);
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
    /// expiry pins, the principal header matched the session binding, the
    /// signed-header profile is active, the detached signature verifier accepted
    /// the exact payload bytes, and the nonce redemption record completed
    /// directory synchronization. Signature verification runs before any
    /// nonce-storage read or write and before the challenge is consumed. The
    /// caller may proceed to authorization,
    /// idempotency-index lookup and dispatch. Authentication refusals are
    /// mapped to HTTP 401, except that different payload bytes presented with
    /// a consumed token are the wire table's payload-mismatch conflict and map
    /// to HTTP 422.
    pub fn authenticate<V>(
        &mut self,
        input: &RequestAuthInput,
        payload: &[u8],
        active_profiles: &ProfileSet,
        detached_signature: &[u8],
        verifier: &V,
    ) -> Result<HttpRequest, RequestAuthError>
    where
        V: RequestSignatureVerifier + ?Sized,
    {
        if input.zero_rtt {
            return Err(RequestAuthError::EarlyData);
        }
        if payload.len() > MAX_REQUEST_AUTH_PAYLOAD_BYTES {
            return Err(RequestAuthError::PayloadTooLarge);
        }
        let presented_expired = self
            .challenges
            .get(&input.presented_token)
            .is_some_and(|state| state.expires_ms() <= input.now_ms);
        self.prune_expired(input.now_ms);
        if presented_expired {
            return Err(RequestAuthError::ChallengeExpired);
        }
        let Some(state) = self.challenges.get(&input.presented_token).cloned() else {
            return Err(RequestAuthError::UnknownChallenge);
        };
        let binding = match &state {
            ChallengeState::Pending(pending) => &pending.binding,
            ChallengeState::Consumed(consumed) => &consumed.binding,
        };
        if let ChallengeState::Consumed(_) = &state {
            if binding.session != input.session {
                return Err(RequestAuthError::BindingMismatch("session"));
            }
        }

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
        validate_input_binding(&pending.binding, input)?;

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
        request
            .admit(active_profiles)
            .map_err(RequestAuthError::Wire)?;
        verifier
            .verify_request_signature(&request, payload, detached_signature)
            .map_err(RequestAuthError::Signature)?;

        self.redeem_nonce(&request, input.presented_token, payload)?;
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

    fn redeem_nonce(
        &mut self,
        request: &HttpRequest,
        token: [u8; CTX_ID_LEN],
        payload: &[u8],
    ) -> Result<(), RequestAuthError> {
        let scope = encode_nonce_scope(&request.signed_header, &request.ctx)?;
        let key = NonceKey {
            scope,
            nonce: request.nonce,
        };
        let path = self.nonce_entry_path(&key)?;
        let record = NonceRecord {
            expires_ms: request.expires_ms,
            redemption_id: token,
        };
        let encoded = encode_nonce_entry(&key, &record)?;

        match self
            .storage
            .publish(&path, &encoded, PublishMode::NoReplace)
        {
            Ok(_) => {
                self.pending_nonce_syncs.insert(
                    token,
                    PendingNonceSync {
                        key,
                        redemption_id: token,
                        payload: payload.to_vec(),
                    },
                );
                self.storage.sync_dir(&path.parent())?;
                self.pending_nonce_syncs.remove(&token);
                Ok(())
            }
            Err(StorageFailure::AlreadyExists) => {
                let bytes = self.read_bounded_object(&path, MAX_NONCE_ENTRY_BYTES)?;
                let (stored_key, stored_record) = decode_nonce_entry(&bytes)?;
                if stored_key != key {
                    return Err(RequestAuthError::NonceStoreCorrupted);
                }
                let resumable = self.pending_nonce_syncs.get(&token).is_some_and(|pending| {
                    stored_record.redemption_id == token
                        && pending.key == key
                        && pending.redemption_id == token
                        && pending.payload.as_slice() == payload
                });
                if resumable {
                    self.storage.sync_dir(&path.parent())?;
                    self.pending_nonce_syncs.remove(&token);
                    return Ok(());
                }
                // Completing the directory sync is required even for a refusal.
                // Otherwise an unconfirmed crash-time publish could be lost by the
                // next restart and the same nonce admitted later.
                self.storage.sync_dir(&path.parent())?;
                Err(RequestAuthError::NonceReused)
            }
            Err(failure) => Err(RequestAuthError::Storage(failure)),
        }
    }

    fn nonce_entry_path(&self, key: &NonceKey) -> Result<StoragePath, RequestAuthError> {
        nonce_entry_path(&self.hasher, key)
    }

    fn read_bounded_object(
        &mut self,
        path: &StoragePath,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RequestAuthError> {
        use pqvcs_server_foundation::storage::{
            read_bounded_object, BoundedReadError, BoundedReadOptions,
        };
        let mut options = BoundedReadOptions::new(self.nonce_read_chunk_bytes, Some(max_bytes));
        options.halve_on_bounds_exceeded = true;
        match read_bounded_object(&mut self.storage, path, options) {
            Ok(output) => {
                self.nonce_read_chunk_bytes = output.effective_chunk_bytes;
                Ok(output.bytes)
            }
            Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
                Err(RequestAuthError::Storage(StorageFailure::NotFound))
            }
            Err(BoundedReadError::SizeLimitExceeded { .. }) => {
                Err(RequestAuthError::NonceStoreCorrupted)
            }
            Err(
                BoundedReadError::ZeroReadBound
                | BoundedReadError::OffsetOverflow { .. }
                | BoundedReadError::ProtocolCountViolation { .. },
            ) => Err(storage_protocol_violation()),
            Err(BoundedReadError::Storage(failure)) => Err(RequestAuthError::Storage(failure)),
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

#[doc(hidden)]
pub fn valid_binding(binding: &ChallengeBinding) -> bool {
    canonical_route(&binding.route)
        && binding.route.len() <= MAX_CHALLENGE_ROUTE_BYTES
        && binding.body.digest.len() == binding.body.algorithm.digest_len()
        && valid_signed_header_shape(&binding.signer)
}

fn tagged_bytes(tag: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>, RequestAuthError> {
    let mut out = Vec::new();
    out.extend_from_slice(tag);
    for field in fields {
        push_len_prefixed(&mut out, field).map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    }
    Ok(out)
}

#[doc(hidden)]
pub fn encode_nonce_scope(header: &SignedHeader, ctx: &Ctx) -> Result<Vec<u8>, RequestAuthError> {
    let mut out = Vec::new();
    out.extend_from_slice(NONCE_SCOPE_TAG);
    let profile = profile_id(header.profile);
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

#[doc(hidden)]
pub fn nonce_entry_path<H: ObjectHasher>(
    hasher: &H,
    key: &NonceKey,
) -> Result<StoragePath, RequestAuthError> {
    let preimage = tagged_bytes(NONCE_KEY_TAG, &[&key.scope, &key.nonce])?;
    let digest = hasher.digest(&preimage);
    let mut encoded = String::from("request-auth/nonce/");
    encoded.push_str(&pqvcs_server_foundation::id::hex_lower(digest.as_bytes()));
    StoragePath::parse(encoded.as_bytes()).map_err(|_| RequestAuthError::NonceStoreCorrupted)
}

#[doc(hidden)]
pub fn encode_nonce_entry(
    key: &NonceKey,
    record: &NonceRecord,
) -> Result<Vec<u8>, RequestAuthError> {
    if key.scope.is_empty() || key.scope.len() > MAX_NONCE_SCOPE_BYTES {
        return Err(RequestAuthError::NonceStoreCorrupted);
    }
    let mut out = Vec::new();
    out.extend_from_slice(NONCE_ENTRY_TAG);
    push_len_prefixed(&mut out, &key.scope).map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    push_len_prefixed(&mut out, &key.nonce).map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    push_u64(&mut out, record.expires_ms);
    push_len_prefixed(&mut out, &record.redemption_id)
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    if out.len() > MAX_NONCE_ENTRY_BYTES {
        return Err(RequestAuthError::NonceStoreCorrupted);
    }
    Ok(out)
}

#[doc(hidden)]
pub fn decode_nonce_entry(bytes: &[u8]) -> Result<(NonceKey, NonceRecord), RequestAuthError> {
    if bytes.len() > MAX_NONCE_ENTRY_BYTES {
        return Err(RequestAuthError::NonceStoreCorrupted);
    }
    let mut reader = Reader::new(bytes);
    reader
        .tag(NONCE_ENTRY_TAG)
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    let scope = reader
        .b_max(MAX_NONCE_SCOPE_BYTES)
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    if scope.bytes.is_empty() {
        return Err(RequestAuthError::NonceStoreCorrupted);
    }
    let nonce = reader
        .d()
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    let expires_ms = reader
        .u64()
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    let redemption_id = reader
        .d()
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    reader
        .finish()
        .map_err(|_| RequestAuthError::NonceStoreCorrupted)?;
    Ok((
        NonceKey {
            scope: scope.bytes.to_vec(),
            nonce,
        },
        NonceRecord {
            expires_ms,
            redemption_id,
        },
    ))
}

fn storage_protocol_violation() -> RequestAuthError {
    RequestAuthError::Storage(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::ProtocolViolation,
    )))
}

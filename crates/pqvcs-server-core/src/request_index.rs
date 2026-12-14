//! Immutable scoped request/idempotency index (task 3.19).
//!
//! The index is deliberately small and total: a stable scope plus a fixed-width
//! request token selects exactly one immutable first intent. The canonical
//! payload is hashed before lookup, while signature bytes remain only in the
//! preserved intent. Consequently a valid signature variant of the same
//! canonical payload selects the same key and receives the first stored bytes,
//! while the same token with a changed payload is refused as
//! [`DomainError::Conflict`] with [`ConflictKind::TokenPayloadMismatch`], the
//! mismatch an HTTP adapter maps to status 422.
//!
//! There is no success, promise, entry or tentative-main state here. This type
//! records only the opaque first request intent needed by later admission and
//! finalization lanes. Lookup compares before mutation; insertion uses the
//! durable CAS plus a no-replace link object and never overwrites a winner.

use std::fmt;

use crate::cas::{CasError, CasNonce, CasStore, ObjectHasher};
use crate::encoding::push_len_prefixed;
use crate::error::{
    BackendError, BackendErrorKind, ConflictKind, DomainError, RefusalReason, StorageFailure,
};
use crate::id::Digest48;
use crate::rec_codec::{Reader, RecordError, MAX_RECORD_BYTES};
use crate::storage::{StorageFs, StoragePath};

/// Public HTTP status fixed by the approved mapping for a token/payload mismatch.
pub const TOKEN_PAYLOAD_MISMATCH_HTTP_STATUS: u16 = 422;
/// Length of a client-selected request idempotency token in bytes.
pub const REQUEST_TOKEN_LEN: usize = 16;
/// Length of each stable scope identifier in bytes.
pub const REQUEST_SCOPE_ID_LEN: usize = 16;
/// Default maximum canonical payload bytes hashed for lookup.
pub const DEFAULT_REQUEST_INDEX_MAX_PAYLOAD_BYTES: usize = MAX_RECORD_BYTES;
/// Default maximum preserved signed-intent bytes.
pub const DEFAULT_REQUEST_INDEX_MAX_INTENT_BYTES: usize = MAX_RECORD_BYTES;

const KEY_TAG: &[u8] = b"pqvcs/request-index/key/v1\0";
const PAYLOAD_TAG: &[u8] = b"pqvcs/request-index/payload/v1\0";
const LINK_TAG: &[u8] = b"pqvcs/request-index/link/v1\0";
const RECORD_TAG: &[u8] = b"pqvcs/request-index/record/v1\0";
const LINK_READ_CHUNK_BYTES: usize = 128;
const MAX_LINK_BYTES: usize = 512;

/// A fixed-width client-selected idempotency token.
///
/// The token is opaque. It is never a server one-use authentication challenge:
/// retries authenticate under a fresh challenge while presenting this stable
/// request token for index lookup.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestToken([u8; REQUEST_TOKEN_LEN]);

impl RequestToken {
    /// Length in bytes.
    pub const LEN: usize = REQUEST_TOKEN_LEN;

    /// Wraps exactly the fixed-width token bytes.
    pub const fn from_array(bytes: [u8; REQUEST_TOKEN_LEN]) -> Self {
        Self(bytes)
    }

    /// Wraps a slice only when it has exactly the fixed width.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        if bytes.len() != Self::LEN {
            return Err(DomainError::refused(RefusalReason::MalformedInput));
        }
        let mut out = [0u8; REQUEST_TOKEN_LEN];
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Deterministically constructs a token from a small integer. This is
    /// useful for tests and simulations; production callers choose unique
    /// tokens from their approved randomness or allocation scheme.
    pub const fn from_u64(value: u64) -> Self {
        Self((value as u128).to_be_bytes())
    }

    /// Borrows the token bytes.
    pub const fn as_bytes(&self) -> &[u8; REQUEST_TOKEN_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal form for deterministic diagnostics.
    pub fn hex(self) -> String {
        crate::id::hex_lower(&self.0)
    }
}

impl fmt::Debug for RequestToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestToken({})", self.hex())
    }
}

/// The stable scope in which one request token is unique.
///
/// These are the durable identity dimensions already bound into `action/v2`:
/// authority domain, repository log and scoped repository. Mutable epochs,
/// head positions, authentication challenges and signature bytes are
/// deliberately absent so reprepares and retries continue to select the first
/// intent instead of minting a fresh key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RequestScope {
    domain: [u8; REQUEST_SCOPE_ID_LEN],
    repo_log: [u8; REQUEST_SCOPE_ID_LEN],
    repo_id: [u8; REQUEST_SCOPE_ID_LEN],
}

impl RequestScope {
    /// Constructs a scope from its three fixed-width identity dimensions.
    pub const fn new(
        domain: [u8; REQUEST_SCOPE_ID_LEN],
        repo_log: [u8; REQUEST_SCOPE_ID_LEN],
        repo_id: [u8; REQUEST_SCOPE_ID_LEN],
    ) -> Self {
        Self {
            domain,
            repo_log,
            repo_id,
        }
    }

    /// Authority domain identifier.
    pub const fn domain(&self) -> &[u8; REQUEST_SCOPE_ID_LEN] {
        &self.domain
    }

    /// Repository-log identifier in the scope width used by `action/v2`.
    pub const fn repo_log(&self) -> &[u8; REQUEST_SCOPE_ID_LEN] {
        &self.repo_log
    }

    /// Scoped repository identifier.
    pub const fn repo_id(&self) -> &[u8; REQUEST_SCOPE_ID_LEN] {
        &self.repo_id
    }
}

impl From<&crate::action_v2::Expect> for RequestScope {
    /// Uses exactly the authority domain, repository log and scoped repository
    /// pinned for `action/v2` verification. This keeps token scoping aligned
    /// with the domain-bound payload rather than authentication or epoch state.
    fn from(expect: &crate::action_v2::Expect) -> Self {
        Self::new(expect.domain, expect.repo_log, expect.repo_id)
    }
}

/// Byte limits enforced before any index lookup or storage mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestIndexLimits {
    max_payload_bytes: usize,
    max_intent_bytes: usize,
}

impl RequestIndexLimits {
    /// Constructs nonzero payload and signed-intent limits.
    pub fn new(max_payload_bytes: usize, max_intent_bytes: usize) -> Result<Self, DomainError> {
        if max_payload_bytes == 0 || max_intent_bytes == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                max_payload_bytes,
                max_intent_bytes,
            })
        }
    }

    /// Conservative interface defaults. Deployments still need an explicit
    /// operation-specific sizing decision outside this type.
    pub fn interface_default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_REQUEST_INDEX_MAX_PAYLOAD_BYTES,
            max_intent_bytes: DEFAULT_REQUEST_INDEX_MAX_INTENT_BYTES,
        }
    }

    /// Maximum canonical payload bytes.
    pub const fn max_payload_bytes(self) -> usize {
        self.max_payload_bytes
    }

    /// Maximum preserved signed-intent bytes.
    pub const fn max_intent_bytes(self) -> usize {
        self.max_intent_bytes
    }
}

impl Default for RequestIndexLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// One request whose first signed intent may be preserved.
///
/// `canonical_payload` must be the exact unsigned canonical payload bytes whose
/// meaning is being deduplicated (for `action/v2`, the exact record payload,
/// excluding every detached signature package). `signed_intent` is the exact
/// first signed request representation to preserve. It may be the same bytes
/// when the signed representation itself is canonical, or a carrier containing
/// one valid signature variant. Equality is determined only by scope, token
/// and the domain-separated digest of `canonical_payload`.
///
/// This sans-I/O index does not verify signatures. The caller must already
/// have authenticated `signed_intent` and verified that it signs exactly
/// `canonical_payload` in `scope`; otherwise the equality contract is outside
/// the index's control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestIntent {
    scope: RequestScope,
    token: RequestToken,
    canonical_payload: Vec<u8>,
    signed_intent: Vec<u8>,
}

impl RequestIntent {
    /// Constructs an intent. The signed representation must be nonempty.
    pub fn new(
        scope: RequestScope,
        token: RequestToken,
        canonical_payload: Vec<u8>,
        signed_intent: Vec<u8>,
    ) -> Result<Self, DomainError> {
        if signed_intent.is_empty() {
            Err(DomainError::refused(RefusalReason::MalformedInput))
        } else {
            Ok(Self {
                scope,
                token,
                canonical_payload,
                signed_intent,
            })
        }
    }

    /// Stable token scope.
    pub const fn scope(&self) -> RequestScope {
        self.scope
    }

    /// Stable idempotency token.
    pub const fn token(&self) -> RequestToken {
        self.token
    }

    /// Exact canonical unsigned payload bytes used for equality.
    pub fn canonical_payload(&self) -> &[u8] {
        &self.canonical_payload
    }

    /// Exact signed request representation offered by this caller.
    pub fn signed_intent(&self) -> &[u8] {
        &self.signed_intent
    }
}

/// The immutable first intent selected by one scoped token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRequest {
    scope: RequestScope,
    token: RequestToken,
    payload_digest: Digest48,
    record_digest: Digest48,
    signed_intent: Vec<u8>,
}

impl StoredRequest {
    /// Stable token scope.
    pub const fn scope(&self) -> RequestScope {
        self.scope
    }

    /// Stable idempotency token.
    pub const fn token(&self) -> RequestToken {
        self.token
    }

    /// Domain-separated digest of the canonical unsigned payload.
    pub const fn payload_digest(&self) -> Digest48 {
        self.payload_digest
    }

    /// Digest of the immutable CAS record preserving this first intent.
    pub const fn record_digest(&self) -> Digest48 {
        self.record_digest
    }

    /// Exact first signed request bytes. A signature-variant retry receives
    /// these original bytes, never its replacement bytes.
    pub fn signed_intent(&self) -> &[u8] {
        &self.signed_intent
    }
}

/// Result of an idempotent insertion attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestIndexOutcome {
    /// This call won the no-replace insertion and durably linked the intent.
    Recorded(StoredRequest),
    /// A first intent already existed and was returned unchanged.
    Existing(StoredRequest),
}

impl RequestIndexOutcome {
    /// The selected immutable first intent.
    pub const fn stored(&self) -> &StoredRequest {
        match self {
            Self::Recorded(stored) | Self::Existing(stored) => stored,
        }
    }

    /// Whether this outcome was an idempotent replay rather than the insertion winner.
    pub const fn is_replay(&self) -> bool {
        matches!(self, Self::Existing(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoredLink {
    scope: RequestScope,
    token: RequestToken,
    payload_digest: Digest48,
    record_digest: Digest48,
}

fn fixed_array16(bytes: &[u8]) -> [u8; REQUEST_SCOPE_ID_LEN] {
    let mut out = [0u8; REQUEST_SCOPE_ID_LEN];
    out.copy_from_slice(bytes);
    out
}

fn fixed_digest48(bytes: &[u8]) -> Digest48 {
    let mut out = [0u8; 48];
    out.copy_from_slice(bytes);
    Digest48::from_array(out)
}

fn tagged_bytes(tag: &[u8], fields: &[&[u8]]) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::new();
    out.extend_from_slice(tag);
    for field in fields {
        push_len_prefixed(&mut out, field)?;
    }
    Ok(out)
}

fn encode_record(
    scope: RequestScope,
    token: RequestToken,
    payload_digest: Digest48,
    signed_intent: &[u8],
) -> Result<Vec<u8>, DomainError> {
    tagged_bytes(
        RECORD_TAG,
        &[
            scope.domain(),
            scope.repo_log(),
            scope.repo_id(),
            token.as_bytes(),
            payload_digest.as_bytes(),
            signed_intent,
        ],
    )
}

fn encode_link(link: StoredLink) -> Result<Vec<u8>, DomainError> {
    tagged_bytes(
        LINK_TAG,
        &[
            link.scope.domain(),
            link.scope.repo_log(),
            link.scope.repo_id(),
            link.token.as_bytes(),
            link.payload_digest.as_bytes(),
            link.record_digest.as_bytes(),
        ],
    )
}

fn corrupted() -> DomainError {
    DomainError::Storage(StorageFailure::Corrupted)
}

fn record_corrupted(_: RecordError) -> DomainError {
    corrupted()
}

fn decode_link(bytes: &[u8]) -> Result<StoredLink, DomainError> {
    let mut reader = Reader::new(bytes);
    reader.tag(LINK_TAG).map_err(record_corrupted)?;
    let domain = reader.d().map_err(record_corrupted)?;
    let repo_log = reader.d().map_err(record_corrupted)?;
    let repo_id = reader.d().map_err(record_corrupted)?;
    let token = reader
        .b_exact(RequestToken::LEN)
        .map_err(record_corrupted)?;
    let payload_digest = reader.b_exact(48).map_err(record_corrupted)?;
    let record_digest = reader.b_exact(48).map_err(record_corrupted)?;
    reader.finish().map_err(record_corrupted)?;
    Ok(StoredLink {
        scope: RequestScope::new(domain, repo_log, repo_id),
        token: RequestToken::from_array(fixed_array16(token.bytes)),
        payload_digest: fixed_digest48(payload_digest.bytes),
        record_digest: fixed_digest48(record_digest.bytes),
    })
}

fn decode_record(
    bytes: &[u8],
    max_intent_bytes: usize,
) -> Result<(RequestScope, RequestToken, Digest48, Vec<u8>), DomainError> {
    let mut reader = Reader::new(bytes);
    reader.tag(RECORD_TAG).map_err(record_corrupted)?;
    let domain = reader.d().map_err(record_corrupted)?;
    let repo_log = reader.d().map_err(record_corrupted)?;
    let repo_id = reader.d().map_err(record_corrupted)?;
    let token = reader
        .b_exact(RequestToken::LEN)
        .map_err(record_corrupted)?;
    let payload_digest = reader.b_exact(48).map_err(record_corrupted)?;
    let signed_intent = reader.b_max(max_intent_bytes).map_err(record_corrupted)?;
    reader.finish().map_err(record_corrupted)?;
    if signed_intent.bytes.is_empty() {
        return Err(corrupted());
    }
    Ok((
        RequestScope::new(domain, repo_log, repo_id),
        RequestToken::from_array(fixed_array16(token.bytes)),
        fixed_digest48(payload_digest.bytes),
        signed_intent.bytes.to_vec(),
    ))
}

fn cas_domain_error(error: CasError) -> DomainError {
    match error {
        CasError::Storage(failure) => DomainError::Storage(failure),
        CasError::BoundsExceeded => DomainError::refused(RefusalReason::BoundExceeded),
        // A staging conflict or corrupt CAS winner is integrity evidence at
        // this boundary. It is never repaired by replacement.
        CasError::StagingConflict | CasError::CorruptWinner | CasError::Internal => corrupted(),
    }
}

fn payload_conflict() -> DomainError {
    DomainError::Conflict(ConflictKind::TokenPayloadMismatch)
}

fn storage_protocol_violation() -> DomainError {
    DomainError::Storage(StorageFailure::Backend(BackendError::new(
        BackendErrorKind::ProtocolViolation,
    )))
}

/// Immutable request index over a durable [`CasStore`].
///
/// The type holds no in-memory index. Restart recovery is therefore the same
/// verified storage path as ordinary lookup: read the immutable no-replace
/// link, re-read and hash-verify the CAS record, then compare all scope,
/// token and payload fields before using the preserved intent.
#[derive(Debug, Clone)]
pub struct RequestIndex<S, H> {
    cas: CasStore<S, H>,
    limits: RequestIndexLimits,
}

impl<S, H> RequestIndex<S, H> {
    /// Creates an index with conservative interface-default byte limits.
    pub fn new(cas: CasStore<S, H>) -> Self {
        Self::with_limits(cas, RequestIndexLimits::interface_default())
    }

    /// Creates an index with explicit validated limits.
    pub const fn with_limits(cas: CasStore<S, H>, limits: RequestIndexLimits) -> Self {
        Self { cas, limits }
    }

    /// Configured byte limits.
    pub const fn limits(&self) -> RequestIndexLimits {
        self.limits
    }

    /// Borrows the underlying durable CAS.
    pub const fn cas(&self) -> &CasStore<S, H> {
        &self.cas
    }

    /// Mutably borrows the underlying durable CAS.
    pub fn cas_mut(&mut self) -> &mut CasStore<S, H> {
        &mut self.cas
    }
}

impl<S, H> RequestIndex<S, H>
where
    S: StorageFs,
    H: ObjectHasher,
{
    fn validate_payload(&self, canonical_payload: &[u8]) -> Result<(), DomainError> {
        if canonical_payload.len() > self.limits.max_payload_bytes() {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(())
        }
    }

    fn validate_signed_intent(&self, signed_intent: &[u8]) -> Result<(), DomainError> {
        if signed_intent.is_empty() {
            Err(DomainError::refused(RefusalReason::MalformedInput))
        } else if signed_intent.len() > self.limits.max_intent_bytes() {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(())
        }
    }

    fn payload_digest(&self, canonical_payload: &[u8]) -> Result<Digest48, DomainError> {
        self.validate_payload(canonical_payload)?;
        let preimage = tagged_bytes(PAYLOAD_TAG, &[canonical_payload])?;
        Ok(self.cas.hasher().digest(&preimage))
    }

    fn key_digest(
        &self,
        scope: RequestScope,
        token: RequestToken,
    ) -> Result<Digest48, DomainError> {
        let preimage = tagged_bytes(
            KEY_TAG,
            &[
                scope.domain(),
                scope.repo_log(),
                scope.repo_id(),
                token.as_bytes(),
            ],
        )?;
        Ok(self.cas.hasher().digest(&preimage))
    }

    fn key_path(
        &self,
        scope: RequestScope,
        token: RequestToken,
    ) -> Result<StoragePath, DomainError> {
        let digest = self.key_digest(scope, token)?;
        let mut encoded = String::from("request-index/");
        encoded.push_str(&digest.hex());
        StoragePath::parse(encoded.as_bytes())
    }

    fn read_bounded_link(&mut self, path: &StoragePath) -> Result<Vec<u8>, DomainError> {
        let mut bytes = Vec::new();
        let mut offset = 0u64;
        let mut chunk = [0u8; LINK_READ_CHUNK_BYTES];
        loop {
            let count = self
                .cas
                .storage_mut()
                .read_at(path, offset, &mut chunk)
                .map_err(DomainError::from)?;
            if count > chunk.len() {
                return Err(storage_protocol_violation());
            }
            if count == 0 {
                return Ok(bytes);
            }
            let next_len = bytes.len().checked_add(count).ok_or_else(corrupted)?;
            if next_len > MAX_LINK_BYTES {
                return Err(corrupted());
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

    fn read_link(&mut self, path: &StoragePath) -> Result<Option<StoredLink>, DomainError> {
        let bytes = match self.read_bounded_link(path) {
            Ok(bytes) => bytes,
            Err(DomainError::Storage(StorageFailure::NotFound)) => return Ok(None),
            Err(error) => return Err(error),
        };
        decode_link(&bytes).map(Some)
    }

    fn validate_link_scope(
        &self,
        link: StoredLink,
        scope: RequestScope,
        token: RequestToken,
    ) -> Result<(), DomainError> {
        if link.scope == scope && link.token == token {
            Ok(())
        } else {
            Err(corrupted())
        }
    }

    fn load_stored(&mut self, link: StoredLink) -> Result<StoredRequest, DomainError> {
        let bytes = self.cas.get(link.record_digest).map_err(cas_domain_error)?;
        let (scope, token, payload_digest, signed_intent) =
            decode_record(&bytes, self.limits.max_intent_bytes())?;
        if scope != link.scope || token != link.token || payload_digest != link.payload_digest {
            return Err(corrupted());
        }
        Ok(StoredRequest {
            scope,
            token,
            payload_digest,
            record_digest: link.record_digest,
            signed_intent,
        })
    }

    fn compare_stored_payload(
        stored: StoredRequest,
        payload_digest: Digest48,
    ) -> Result<StoredRequest, DomainError> {
        if stored.payload_digest() == payload_digest {
            Ok(stored)
        } else {
            Err(payload_conflict())
        }
    }

    fn existing_for_key(
        &mut self,
        path: &StoragePath,
        scope: RequestScope,
        token: RequestToken,
        payload_digest: Digest48,
    ) -> Result<Option<StoredRequest>, DomainError> {
        let Some(link) = self.read_link(path)? else {
            return Ok(None);
        };
        self.validate_link_scope(link, scope, token)?;
        let stored = self.load_stored(link)?;
        // Confirm the winner before either replay or conflict is externally
        // visible. Otherwise a response could name a first intent that a crash
        // then erases, allowing a later payload to take the same key.
        self.cas.storage_mut().sync_dir(&path.parent())?;
        Self::compare_stored_payload(stored, payload_digest).map(Some)
    }

    /// Looks up a scoped token without inserting anything.
    ///
    /// `Ok(None)` means no first intent exists. A changed payload for an
    /// existing token is still a conflict, never a cache miss that could be
    /// overwritten by a later mutation. Before `Some` is returned the link
    /// parent is synchronized, so a retry can finish durability confirmation
    /// left incomplete by an earlier crashed insertion without changing any
    /// indexed bytes.
    pub fn lookup(
        &mut self,
        scope: RequestScope,
        token: RequestToken,
        canonical_payload: &[u8],
    ) -> Result<Option<StoredRequest>, DomainError> {
        let payload_digest = self.payload_digest(canonical_payload)?;
        let path = self.key_path(scope, token)?;
        self.existing_for_key(&path, scope, token, payload_digest)
    }

    /// Returns the first intent for `intent`, inserting it when the scoped
    /// token is absent.
    ///
    /// The insertion order is compare, immutable CAS record, no-replace link,
    /// parent-directory synchronization. If a concurrent winner appears after
    /// the first compare, the winner is re-read and verified and this caller's
    /// bytes are not linked. A same-payload signature variant therefore still
    /// receives the first intent. A different payload is
    /// [`DomainError::Conflict`] with [`ConflictKind::TokenPayloadMismatch`].
    /// Losing CAS bytes whose link insertion lost a race remain unreferenced
    /// immutable objects, exactly like other unreferenced CAS artifacts.
    pub fn lookup_or_record(
        &mut self,
        intent: &RequestIntent,
    ) -> Result<RequestIndexOutcome, DomainError> {
        self.validate_signed_intent(intent.signed_intent())?;
        let scope = intent.scope();
        let token = intent.token();
        let payload_digest = self.payload_digest(intent.canonical_payload())?;
        let path = self.key_path(scope, token)?;
        if let Some(stored) = self.existing_for_key(&path, scope, token, payload_digest)? {
            return Ok(RequestIndexOutcome::Existing(stored));
        }

        let record_bytes = encode_record(scope, token, payload_digest, intent.signed_intent())?;
        let expected_record_digest = self.cas.hasher().digest(&record_bytes);
        let reference = self
            .cas
            .put(&record_bytes, record_nonce(expected_record_digest))
            .map_err(cas_domain_error)?;
        let link = StoredLink {
            scope,
            token,
            payload_digest,
            record_digest: reference.digest(),
        };
        let link_bytes = encode_link(link)?;
        let parent = path.parent();
        match self.cas.storage_mut().create_exclusive(&path, &link_bytes) {
            Ok(()) => {
                // A successful exclusive create is still re-read before the
                // link becomes authoritative, mirroring the CAS winner check.
                // The bytes are fixed by the no-replace comparison; a mismatch
                // is corruption and is never repaired by replacement.
                let winner_bytes = self.read_bounded_link(&path)?;
                if winner_bytes != link_bytes {
                    return Err(corrupted());
                }
                self.cas.storage_mut().sync_dir(&parent)?;
                Ok(RequestIndexOutcome::Recorded(StoredRequest {
                    scope,
                    token,
                    payload_digest,
                    record_digest: reference.digest(),
                    signed_intent: intent.signed_intent().to_vec(),
                }))
            }
            Err(StorageFailure::AlreadyExists) => {
                let Some(winner) = self.read_link(&path)? else {
                    return Err(corrupted());
                };
                self.validate_link_scope(winner, scope, token)?;
                let stored = self.load_stored(winner)?;
                self.cas.storage_mut().sync_dir(&parent)?;
                Self::compare_stored_payload(stored, payload_digest)
                    .map(RequestIndexOutcome::Existing)
            }
            Err(failure) => Err(DomainError::Storage(failure)),
        }
    }
}

fn record_nonce(record_digest: Digest48) -> CasNonce {
    // The nonce is only a staging-name allocator. Deriving it from the
    // content name makes exact crash retries reuse the same staged object
    // while distinct preserved intents normally use distinct staging names.
    // A truncated-name collision fails closed as CAS integrity evidence; it
    // never causes different bytes to be treated as the same object.
    let mut nonce = [0u8; CasNonce::LEN];
    let (first, _) = record_digest.as_bytes().split_at(CasNonce::LEN);
    nonce.copy_from_slice(first);
    CasNonce::from_array(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(fill: u8) -> RequestScope {
        RequestScope::new(
            [fill; 16],
            [fill.wrapping_add(1); 16],
            [fill.wrapping_add(2); 16],
        )
    }

    // Feature: m4-server-core, Property AT-08/AT-C08: immutable request index codecs are exact
    #[test]
    fn request_index_positive_record_and_link_roundtrip_are_exact() {
        let payload_digest = Digest48::from_array([7; 48]);
        let record_digest = Digest48::from_array([8; 48]);
        let record = encode_record(
            scope(3),
            RequestToken::from_u64(9),
            payload_digest,
            b"signed first intent",
        )
        .expect("encode record");
        let decoded = decode_record(&record, 1024).expect("decode record");
        assert_eq!(decoded.0, scope(3));
        assert_eq!(decoded.1, RequestToken::from_u64(9));
        assert_eq!(decoded.2, payload_digest);
        assert_eq!(decoded.3, b"signed first intent");

        let link = StoredLink {
            scope: scope(3),
            token: RequestToken::from_u64(9),
            payload_digest,
            record_digest,
        };
        let encoded = encode_link(link).expect("encode link");
        assert_eq!(decode_link(&encoded).expect("decode link"), link);
    }

    // Feature: m4-server-core, Property AT-C08: malformed immutable index bytes fail closed
    #[test]
    fn request_index_negative_malformed_link_and_record_are_storage_corruption() {
        assert_eq!(decode_link(b""), Err(corrupted()));
        assert_eq!(decode_link(b"not a link"), Err(corrupted()));
        assert_eq!(decode_record(b"", 32), Err(corrupted()));

        let payload_digest = Digest48::from_array([7; 48]);
        let mut record = encode_record(scope(4), RequestToken::from_u64(4), payload_digest, b"x")
            .expect("encode record");
        record.pop();
        assert_eq!(decode_record(&record, 32), Err(corrupted()));
    }

    #[test]
    fn request_index_positive_action_expect_scope_preserves_field_order() {
        let expect = crate::action_v2::Expect {
            domain: [1; 16],
            repo_log: [2; 16],
            repo_id: [3; 16],
            native: crate::rec_codec::HashAlg::Sha384,
        };
        let scoped = RequestScope::from(&expect);
        assert_eq!(scoped.domain(), &[1; 16]);
        assert_eq!(scoped.repo_log(), &[2; 16]);
        assert_eq!(scoped.repo_id(), &[3; 16]);
    }

    #[test]
    fn request_index_negative_empty_signed_intent_and_bad_token_width_are_refused() {
        assert_eq!(
            RequestIntent::new(scope(1), RequestToken::from_u64(1), Vec::new(), Vec::new()),
            Err(DomainError::refused(RefusalReason::MalformedInput))
        );
        assert_eq!(
            RequestToken::from_slice(b"short"),
            Err(DomainError::refused(RefusalReason::MalformedInput))
        );
        assert_eq!(
            RequestIndexLimits::new(0, 1),
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        );
    }
}

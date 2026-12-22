//! Private presealed land-receipt issuance (task 3.12).
//!
//! The issuer binds the reserved journal prefix, signer epoch, publication
//! fence, logical signer expiry and remaining signer-use account before
//! dispatch. It rechecks those facts when the signer returns, discarding a
//! stale signature before any storage write, and persists only an immutable
//! private record containing exact receipt bytes. Exact replay reads that
//! record before any signer call. Group install remains the responsibility of
//! the later fenced-install task.

use std::error::Error;
use std::fmt;

use pqvcs_server_error::error::{SignFailure, StorageFailure};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::rec_codec::{put_b, put_u64, Reader, RecordError, RecordErrorKind};
use pqvcs_server_foundation::storage::{FenceToken, StorageFs, StoragePath};
use pqvcs_server_foundation::wire::{profile_id, SignedHeader};
use pqvcs_server_identity::sign::{Remaining, SignPurpose, VerifiedPackage, MAX_SIGNATURE_BYTES};
use pqvcs_server_ops::cas::ObjectHasher;
use pqvcs_server_ops::group_boundary::Tuple;
use pqvcs_server_ops::land_receipt::{self, Id as NativeId, ReceiptPin};

/// Tag of the local immutable preseal record. This is private durable state,
/// not a published authority record or admission wire type.
pub const PRESEAL_RECORD_TAG: &[u8] = b"pqvcs-server-core/preseal-private/v1\0";
/// Maximum bytes accepted for one private preseal record.
pub const MAX_PRESEAL_RECORD_BYTES: usize = 400_000;
/// Maximum bytes accepted for a signature algorithm name in a record.
pub const MAX_PRESEAL_ALGORITHM_BYTES: usize = 256;
/// Maximum bytes accepted for a native journal root.
pub const MAX_PRESEAL_ROOT_BYTES: usize = 64;

fn malformed(message: &'static str) -> PresealError {
    PresealError::MalformedInput(message)
}

fn wb(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), PresealError> {
    let len = u32::try_from(bytes.len()).map_err(|_| malformed("oversized wire field"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn wu(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn wid(out: &mut Vec<u8>, id: &NativeId) -> Result<(), PresealError> {
    wb(out, &id.0)?;
    wb(out, &id.1)
}

fn signed_header(out: &mut Vec<u8>, header: &SignedHeader) -> Result<(), PresealError> {
    wb(out, profile_id(header.profile))?;
    wb(out, &header.algorithm)?;
    let count = u32::try_from(header.key_ids.len()).map_err(|_| malformed("too many key ids"))?;
    out.extend_from_slice(&count.to_be_bytes());
    for key_id in &header.key_ids {
        wb(out, key_id)?;
    }
    Ok(())
}

fn signed_receipt_bytes(
    payload: &[u8],
    algorithm: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, PresealError> {
    let mut out = Vec::new();
    wb(&mut out, payload)?;
    wb(&mut out, algorithm)?;
    wb(&mut out, signature)?;
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn object_path(pin: &ReceiptPin, seq: u64, fence: FenceToken) -> Result<StoragePath, PresealError> {
    let text = format!(
        "preseal/private/{}/{}/{}/{seq:016x}/{:016x}",
        hex(&pin.domain),
        hex(&pin.repo),
        hex(&pin.journal_log),
        fence.get()
    );
    StoragePath::parse(text.as_bytes()).map_err(|_| malformed("preseal storage path"))
}

fn write_remaining(out: &mut Vec<u8>, remaining: Remaining) {
    match remaining {
        Remaining::Unlimited => put_u64(out, 0),
        Remaining::Count(count) => {
            put_u64(out, 1);
            put_u64(out, count);
        }
        Remaining::Unknown => put_u64(out, 2),
    }
}

fn read_remaining(reader: &mut Reader<'_>) -> Result<Remaining, RecordError> {
    match reader.u64()? {
        0 => Ok(Remaining::Unlimited),
        1 => Ok(Remaining::Count(reader.u64()?)),
        2 => Ok(Remaining::Unknown),
        _ => Err(RecordError::new(RecordErrorKind::InvalidValue, 0)),
    }
}

fn remaining_transition_valid(before: Remaining, after: Remaining) -> bool {
    match (before, after) {
        (Remaining::Unlimited, Remaining::Unlimited) => true,
        (Remaining::Count(before), Remaining::Count(after)) => after.checked_add(1) == Some(before),
        (Remaining::Unknown, Remaining::Unknown | Remaining::Count(_)) => true,
        _ => false,
    }
}

/// Exact wire-level facts used to construct the unsigned receipt payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresealInput {
    /// Externally pinned authority/repository scope.
    pub pin: ReceiptPin,
    /// Authority-journal sequence of the land event.
    pub seq: u64,
    /// Repository-log entry index.
    pub index: u64,
    /// Land-entry native ID.
    pub entry: NativeId,
    /// Result-tree native ID.
    pub tree: NativeId,
    /// Land-envelope native ID.
    pub envelope: NativeId,
    /// Root of the journal prefix through the land, excluding receipt and seal.
    pub prefix_root: NativeId,
    /// Certificate payload ID of the signing Repo key.
    pub cert: [u8; 48],
    /// Typed public key from the trusted Repo certificate named by `cert`.
    pub signer_public_key: Vec<u8>,
    /// Certificate epoch named in the receipt.
    pub epoch: u64,
    /// Durable commit time selected by admission.
    pub commit_ms: u64,
    /// Exact maximum witness delay `M` in milliseconds.
    pub max_delay_ms: u64,
    /// Signed header naming profile, algorithm and component key IDs.
    pub header: SignedHeader,
}

impl PresealInput {
    fn payload(&self) -> Result<Vec<u8>, PresealError> {
        let mut out = land_receipt::TAG.to_vec();
        signed_header(&mut out, &self.header)?;
        wb(&mut out, &self.pin.domain)?;
        wb(&mut out, &self.pin.repo)?;
        wb(&mut out, &self.pin.journal_log)?;
        wb(&mut out, &self.pin.repo_log)?;
        wu(&mut out, self.seq);
        wu(&mut out, self.index);
        wid(&mut out, &self.entry)?;
        wid(&mut out, &self.tree)?;
        wid(&mut out, &self.envelope)?;
        wu(
            &mut out,
            self.seq
                .checked_add(1)
                .ok_or(malformed("prefix size overflow"))?,
        );
        wid(&mut out, &self.prefix_root)?;
        wb(&mut out, &self.cert)?;
        wu(&mut out, self.epoch);
        wu(&mut out, self.commit_ms);
        wu(&mut out, self.max_delay_ms);
        wu(&mut out, land_receipt::TIER_OPERATOR_BOUNDED);
        wu(&mut out, land_receipt::STATE_DURABLE_COMMITTED);
        if out.len() > land_receipt::MAX_BYTES {
            return Err(malformed("oversized land receipt"));
        }
        Ok(out)
    }
}

/// Facts reserved before signer dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresealBinding {
    /// Reserved journal prefix through the land.
    pub reserved_prefix: Tuple,
    /// Authorized signer epoch at reservation.
    pub signer_epoch: u64,
    /// Publication/lease fence at reservation.
    pub fence: FenceToken,
    /// Logical dispatch time.
    pub issued_at_ms: u64,
    /// Exclusive signer-validity expiry for this epoch.
    pub not_after_ms: u64,
    /// Signer-use account before first dispatch.
    pub remaining_before: Remaining,
}

impl PresealBinding {
    fn remaining_time(&self) -> Result<u64, PresealError> {
        self.not_after_ms
            .checked_sub(self.issued_at_ms)
            .filter(|remaining| *remaining != 0)
            .ok_or(PresealError::SignerExpired)
    }
}

/// Current facts sampled immediately after a signer return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresealRecheck {
    /// Current reserved journal prefix.
    pub reserved_prefix: Tuple,
    /// Current authorized signer epoch.
    pub signer_epoch: u64,
    /// Current publication/lease fence.
    pub fence: FenceToken,
    /// Logical recheck time.
    pub now_ms: u64,
    /// Current signer-use account.
    pub remaining: Remaining,
}

/// Exact errors produced by preseal issuance and private-record verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresealError {
    /// Input or durable state is malformed for this seam.
    MalformedInput(&'static str),
    /// The receipt wire payload is invalid.
    ReceiptCodec(pqvcs_server_foundation::wire::WireError),
    /// The private record encoding is invalid.
    RecordCodec(RecordError),
    /// Storage failed.
    Storage(StorageFailure),
    /// The signer failed; uncertainty is propagated rather than retried here.
    Sign(SignFailure),
    /// The signer or receipt epoch differs from the reserved epoch.
    WrongSignerEpoch,
    /// The signer was already expired before dispatch.
    SignerExpired,
    /// Dispatch did not occur at the time reserved for signing.
    DispatchTimeMismatch,
    /// The signer return arrived after its reserved validity expiry.
    StaleReturnedSignature,
    /// The publication/lease fence changed while signing was in flight.
    FenceMismatch,
    /// The reserved journal prefix changed while signing was in flight.
    ReservedPrefixMismatch,
    /// Returned package metadata does not match the exact idempotent request.
    SignaturePackageMismatch,
    /// The signer-reported remaining-use account is inconsistent.
    RemainingCountMismatch,
    /// Exact bytes or hashes differ from the bytes bound before dispatch.
    ReceiptBytesMismatch,
    /// An immutable winner exists but does not contain this exact preseal.
    ConflictingWinner,
}

impl PresealError {
    /// Stable machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_MALFORMED_INPUT",
            Self::ReceiptCodec(error) => error.kind.code(),
            Self::RecordCodec(error) => error.kind.code(),
            Self::Storage(failure) => failure.code(),
            Self::Sign(failure) => failure.code(),
            Self::WrongSignerEpoch => "ERR_WRONG_SIGNER_EPOCH",
            Self::SignerExpired => "ERR_SIGNER_EXPIRED",
            Self::DispatchTimeMismatch => "ERR_DISPATCH_TIME_MISMATCH",
            Self::StaleReturnedSignature => "ERR_STALE_RETURNED_SIGNATURE",
            Self::FenceMismatch => "ERR_FENCE_MISMATCH",
            Self::ReservedPrefixMismatch => "ERR_RESERVED_PREFIX_MISMATCH",
            Self::SignaturePackageMismatch => "ERR_SIGNATURE_PACKAGE_MISMATCH",
            Self::RemainingCountMismatch => "ERR_REMAINING_COUNT_MISMATCH",
            Self::ReceiptBytesMismatch => "ERR_RECEIPT_BYTES_MISMATCH",
            Self::ConflictingWinner => "ERR_PRESEAL_CONFLICTING_WINNER",
        }
    }
}

impl fmt::Display for PresealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl Error for PresealError {}
impl From<StorageFailure> for PresealError {
    fn from(value: StorageFailure) -> Self {
        Self::Storage(value)
    }
}
impl From<SignFailure> for PresealError {
    fn from(value: SignFailure) -> Self {
        Self::Sign(value)
    }
}
impl From<RecordError> for PresealError {
    fn from(value: RecordError) -> Self {
        Self::RecordCodec(value)
    }
}
impl From<pqvcs_server_foundation::wire::WireError> for PresealError {
    fn from(value: pqvcs_server_foundation::wire::WireError) -> Self {
        Self::ReceiptCodec(value)
    }
}

/// A validated exact receipt payload. Only this module constructs it, so a
/// signer implementation never receives caller-selected arbitrary bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresealPayload {
    input: PresealInput,
    bytes: Vec<u8>,
    digest: Digest48,
}

impl PresealPayload {
    /// Exact unsigned `land-receipt/v1` payload bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Digest of the exact payload bytes.
    pub const fn digest(&self) -> Digest48 {
        self.digest
    }
    /// Wire-level receipt facts.
    pub const fn input(&self) -> &PresealInput {
        &self.input
    }
}

/// Typed preseal signer boundary. Implementations sign the exact payload
/// bytes and must idempotently return the original package for the same
/// `(request_id, payload digest)` after uncertainty.
pub trait PresealSigner {
    /// Returns an already completed exact request without signing or consuming
    /// a use. Implementations must retain completed packages across restart.
    /// `None` means no completed package exists; this method must never dispatch.
    fn recover_preseal(
        &mut self,
        request_id: SignRequestId,
        payload: &PresealPayload,
    ) -> Result<Option<VerifiedPackage>, SignFailure>;

    /// Signs the validated exact receipt payload.
    fn sign_preseal(
        &mut self,
        request_id: SignRequestId,
        payload: &PresealPayload,
    ) -> Result<VerifiedPackage, SignFailure>;
}

/// A receipt payload and binding ready for one signer dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedPreseal {
    payload: PresealPayload,
    binding: PresealBinding,
    remaining_time_ms: u64,
    path: StoragePath,
    request_id: SignRequestId,
}

impl PreparedPreseal {
    /// Exact payload to sign.
    pub const fn payload(&self) -> &PresealPayload {
        &self.payload
    }
    /// Binding reserved before dispatch.
    pub const fn binding(&self) -> &PresealBinding {
        &self.binding
    }
    /// Derived signer-validity time remaining at dispatch.
    pub const fn remaining_time_ms(&self) -> u64 {
        self.remaining_time_ms
    }
    /// Private immutable storage path selected for this land sequence.
    pub const fn path(&self) -> &StoragePath {
        &self.path
    }

    /// Stable signer request identity derived from the exact receipt payload.
    pub const fn request_id(&self) -> SignRequestId {
        self.request_id
    }
}

/// Decoded immutable private preseal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredPreseal {
    pin: ReceiptPin,
    seq: u64,
    binding: PresealBinding,
    remaining_time_ms: u64,
    remaining_after: Remaining,
    payload: Vec<u8>,
    algorithm: Vec<u8>,
    signature: Vec<u8>,
    payload_digest: Digest48,
    signed_digest: Digest48,
}

impl StoredPreseal {
    /// Pinned scope.
    pub const fn pin(&self) -> ReceiptPin {
        self.pin
    }
    /// Authority-journal land sequence.
    pub const fn seq(&self) -> u64 {
        self.seq
    }
    /// Reservation binding persisted with the receipt.
    pub const fn binding(&self) -> &PresealBinding {
        &self.binding
    }
    /// Derived signer-validity time remaining at dispatch.
    pub const fn remaining_time_ms(&self) -> u64 {
        self.remaining_time_ms
    }
    /// Signer-use account returned with the package.
    pub const fn remaining_after(&self) -> Remaining {
        self.remaining_after
    }
    /// Exact unsigned receipt payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    /// Exact signature bytes.
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
    /// Signature algorithm named by the receipt header.
    pub fn algorithm(&self) -> &[u8] {
        &self.algorithm
    }
    /// Digest of exact payload bytes.
    pub const fn payload_digest(&self) -> Digest48 {
        self.payload_digest
    }
    /// Digest of exact `S(receipt)` bytes.
    pub const fn signed_digest(&self) -> Digest48 {
        self.signed_digest
    }
    /// Reconstructs exact `S(receipt)` bytes: `B(payload)||B(algorithm)||B(signature)`.
    pub fn signed_receipt_bytes(&self) -> Result<Vec<u8>, PresealError> {
        signed_receipt_bytes(&self.payload, &self.algorithm, &self.signature)
    }
}

/// Successful issuance or exact replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresealOutcome {
    /// The signer result was validated and newly persisted.
    Issued(StoredPreseal),
    /// The exact durable preseal already existed; no signer call was made.
    Existing(StoredPreseal),
}

impl PresealOutcome {
    /// The stored preseal selected by this outcome.
    pub const fn stored(&self) -> &StoredPreseal {
        match self {
            Self::Issued(stored) | Self::Existing(stored) => stored,
        }
    }
    /// Whether this was an exact durable replay.
    pub const fn is_replay(&self) -> bool {
        matches!(self, Self::Existing(_))
    }
}

fn validate_binding(input: &PresealInput, binding: &PresealBinding) -> Result<u64, PresealError> {
    let remaining_time = binding.remaining_time()?;
    if binding.signer_epoch != input.epoch {
        return Err(PresealError::WrongSignerEpoch);
    }
    let prefix_size = input
        .seq
        .checked_add(1)
        .ok_or(malformed("prefix size overflow"))?;
    if binding.reserved_prefix.count != prefix_size
        || binding.reserved_prefix.root != input.prefix_root.1
    {
        return Err(PresealError::ReservedPrefixMismatch);
    }
    if input.commit_ms >= binding.not_after_ms {
        return Err(PresealError::SignerExpired);
    }
    Ok(remaining_time)
}

fn validate_decoded(
    decoded: &land_receipt::LandReceiptV1,
    input: &PresealInput,
    binding: &PresealBinding,
) -> Result<(), PresealError> {
    if decoded.epoch != binding.signer_epoch {
        return Err(PresealError::WrongSignerEpoch);
    }
    if decoded.seq != input.seq
        || decoded.index != input.index
        || decoded.entry != input.entry
        || decoded.tree != input.tree
        || decoded.envelope != input.envelope
        || decoded.prefix_root != input.prefix_root
        || decoded.cert != input.cert
        || decoded.commit_ms != input.commit_ms
        || decoded.max_delay_ms != input.max_delay_ms
        || decoded.header != input.header
    {
        return Err(PresealError::ReceiptBytesMismatch);
    }
    validate_binding(input, binding).map(|_| ())
}

fn encode_record(stored: &StoredPreseal) -> Result<Vec<u8>, PresealError> {
    let mut out = PRESEAL_RECORD_TAG.to_vec();
    put_b(&mut out, &stored.pin.domain)?;
    put_b(&mut out, &stored.pin.repo)?;
    put_b(&mut out, &stored.pin.journal_log)?;
    put_b(&mut out, &stored.pin.repo_log)?;
    put_u64(&mut out, stored.seq);
    put_u64(&mut out, stored.binding.reserved_prefix.count);
    put_u64(&mut out, stored.binding.reserved_prefix.end);
    put_b(&mut out, &stored.binding.reserved_prefix.root)?;
    put_u64(&mut out, stored.binding.signer_epoch);
    put_u64(&mut out, stored.binding.fence.get());
    put_u64(&mut out, stored.binding.issued_at_ms);
    put_u64(&mut out, stored.binding.not_after_ms);
    put_u64(&mut out, stored.remaining_time_ms);
    write_remaining(&mut out, stored.binding.remaining_before);
    write_remaining(&mut out, stored.remaining_after);
    put_b(&mut out, &stored.payload)?;
    put_b(&mut out, &stored.algorithm)?;
    put_b(&mut out, &stored.signature)?;
    put_b(&mut out, stored.payload_digest.as_bytes())?;
    put_b(&mut out, stored.signed_digest.as_bytes())?;
    if out.len() > MAX_PRESEAL_RECORD_BYTES {
        return Err(malformed("oversized preseal record"));
    }
    Ok(out)
}

fn digest48(bytes: &[u8]) -> Result<Digest48, PresealError> {
    if bytes.len() != 48 {
        return Err(malformed("digest width"));
    }
    let mut out = [0u8; 48];
    out.copy_from_slice(bytes);
    Ok(Digest48::from_array(out))
}

fn decode_record(bytes: &[u8]) -> Result<StoredPreseal, PresealError> {
    if bytes.len() > MAX_PRESEAL_RECORD_BYTES {
        return Err(malformed("oversized preseal record"));
    }
    if !bytes.starts_with(PRESEAL_RECORD_TAG) {
        return Err(RecordError::new(RecordErrorKind::UnknownRecord, 0).into());
    }
    let mut reader = Reader::new(
        bytes
            .get(PRESEAL_RECORD_TAG.len()..)
            .ok_or(malformed("record tag"))?,
    );
    let pin = ReceiptPin {
        domain: reader.d()?,
        repo: reader.d()?,
        journal_log: reader.d()?,
        repo_log: reader.d()?,
    };
    let seq = reader.u64()?;
    let reserved_prefix = Tuple {
        count: reader.u64()?,
        end: reader.u64()?,
        root: reader.b_max(MAX_PRESEAL_ROOT_BYTES)?.bytes.to_vec(),
    };
    let signer_epoch = reader.u64()?;
    let fence = FenceToken::new(reader.u64()?);
    let issued_at_ms = reader.u64()?;
    let not_after_ms = reader.u64()?;
    let remaining_time_ms = reader.u64()?;
    let remaining_before = read_remaining(&mut reader)?;
    let remaining_after = read_remaining(&mut reader)?;
    let payload = reader.b_max(land_receipt::MAX_BYTES)?.bytes.to_vec();
    let algorithm = reader.b_max(MAX_PRESEAL_ALGORITHM_BYTES)?.bytes.to_vec();
    let signature = reader.b_max(MAX_SIGNATURE_BYTES)?.bytes.to_vec();
    let payload_digest = digest48(reader.b_max(48)?.bytes)?;
    let signed_digest = digest48(reader.b_max(48)?.bytes)?;
    reader.finish()?;
    if issued_at_ms >= not_after_ms
        || not_after_ms.checked_sub(issued_at_ms) != Some(remaining_time_ms)
    {
        return Err(malformed("remaining-time binding"));
    }
    if algorithm.is_empty() || signature.is_empty() {
        return Err(malformed("empty signature fields"));
    }
    Ok(StoredPreseal {
        pin,
        seq,
        binding: PresealBinding {
            reserved_prefix,
            signer_epoch,
            fence,
            issued_at_ms,
            not_after_ms,
            remaining_before,
        },
        remaining_time_ms,
        remaining_after,
        payload,
        algorithm,
        signature,
        payload_digest,
        signed_digest,
    })
}

fn validate_stored<H: ObjectHasher>(
    stored: &StoredPreseal,
    prepared: &PreparedPreseal,
    enabled: &ProfileSet,
    hasher: &H,
) -> Result<(), PresealError> {
    if stored.pin != prepared.payload.input.pin || stored.seq != prepared.payload.input.seq {
        return Err(PresealError::ReceiptBytesMismatch);
    }
    let decoded = land_receipt::decode(&stored.payload, enabled, &stored.pin)?;
    validate_decoded(&decoded, &prepared.payload.input, &prepared.binding)?;
    if stored.binding != prepared.binding {
        if stored.binding.signer_epoch != prepared.binding.signer_epoch {
            return Err(PresealError::WrongSignerEpoch);
        }
        if stored.binding.fence != prepared.binding.fence {
            return Err(PresealError::FenceMismatch);
        }
        if stored.binding.reserved_prefix != prepared.binding.reserved_prefix {
            return Err(PresealError::ReservedPrefixMismatch);
        }
        return Err(PresealError::ReceiptBytesMismatch);
    }
    if stored.remaining_time_ms != prepared.remaining_time_ms {
        return Err(PresealError::ReceiptBytesMismatch);
    }
    if !remaining_transition_valid(stored.binding.remaining_before, stored.remaining_after) {
        return Err(PresealError::RemainingCountMismatch);
    }
    if stored.algorithm != decoded.header.algorithm {
        return Err(PresealError::ReceiptBytesMismatch);
    }
    let payload_digest = hasher.digest(&stored.payload);
    let signed_digest = hasher.digest(&stored.signed_receipt_bytes()?);
    if payload_digest != stored.payload_digest
        || payload_digest != prepared.payload.digest
        || signed_digest != stored.signed_digest
    {
        return Err(PresealError::ReceiptBytesMismatch);
    }
    Ok(())
}

fn read_object<S: StorageFs>(
    storage: &mut S,
    path: &StoragePath,
    maximum: usize,
) -> Result<Vec<u8>, PresealError> {
    use pqvcs_server_foundation::storage::{
        read_bounded_object, BoundedReadError, BoundedReadOptions,
    };
    let chunk_bytes = 8192.min(maximum.saturating_add(1)).max(1);
    let mut options = BoundedReadOptions::new(chunk_bytes, Some(maximum));
    options.clamp_to_adapter_max = true;
    match read_bounded_object(storage, path, options) {
        Ok(output) => Ok(output.bytes),
        Err(BoundedReadError::NotFoundAtStart | BoundedReadError::NotFoundMidRead) => {
            Err(PresealError::Storage(StorageFailure::NotFound))
        }
        Err(BoundedReadError::ZeroReadBound) => {
            Err(PresealError::Storage(StorageFailure::BoundsExceeded))
        }
        Err(BoundedReadError::SizeLimitExceeded { .. }) => {
            Err(malformed("oversized stored preseal"))
        }
        Err(BoundedReadError::ProtocolCountViolation { .. }) => {
            Err(malformed("storage read shape"))
        }
        Err(BoundedReadError::OffsetOverflow { .. }) => Err(malformed("stored preseal offset")),
        Err(BoundedReadError::Storage(error)) => Err(PresealError::Storage(error)),
    }
}

/// Sans-I/O preseal issuer over storage and a caller-injected object hasher.
/// It owns no clock, network, witness handle or install lease.
#[derive(Debug, Clone)]
pub struct PresealIssuer<S, H> {
    storage: S,
    hasher: H,
    enabled: ProfileSet,
}

impl<S, H> PresealIssuer<S, H> {
    /// Creates an issuer for profiles enabled in this authority domain.
    pub const fn new(storage: S, hasher: H, enabled: ProfileSet) -> Self {
        Self {
            storage,
            hasher,
            enabled,
        }
    }

    /// Borrows storage.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutably borrows storage.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    /// Consumes the issuer and returns storage.
    pub fn into_storage(self) -> S {
        self.storage
    }
}

impl<S: StorageFs, H: ObjectHasher> PresealIssuer<S, H> {
    /// Constructs and validates exact payload bytes and the reservation binding.
    /// Strict receipts are refused until the signer package represents ML-DSA-only keys.
    /// This method performs no storage or signer mutation.
    pub fn prepare(
        &self,
        input: PresealInput,
        binding: PresealBinding,
    ) -> Result<PreparedPreseal, PresealError> {
        if input.header.profile == pqvcs_server_foundation::config::Profile::Strict {
            return Err(PresealError::SignaturePackageMismatch);
        }
        let remaining_time_ms = validate_binding(&input, &binding)?;
        let bytes = input.payload()?;
        let decoded = land_receipt::decode(&bytes, &self.enabled, &input.pin)?;
        validate_decoded(&decoded, &input, &binding)?;
        let (_, component_key_ids) = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(
            &input.header.algorithm,
            &input.signer_public_key,
        )
        .map_err(|_| PresealError::SignaturePackageMismatch)?;
        if component_key_ids != input.header.key_ids {
            return Err(PresealError::SignaturePackageMismatch);
        }
        let digest = self.hasher.digest(&bytes);
        let path = object_path(&input.pin, input.seq, binding.fence)?;
        let mut request_bytes = [0u8; 16];
        request_bytes.copy_from_slice(&digest.as_bytes()[..16]);
        let request_id = SignRequestId::from_array(request_bytes);
        Ok(PreparedPreseal {
            payload: PresealPayload {
                input,
                bytes,
                digest,
            },
            binding,
            remaining_time_ms,
            path,
            request_id,
        })
    }

    fn existing(
        &mut self,
        prepared: &PreparedPreseal,
    ) -> Result<Option<StoredPreseal>, PresealError> {
        match self.storage.stat(&prepared.path) {
            Ok(_) => {}
            Err(StorageFailure::NotFound) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        let bytes = match read_object(&mut self.storage, &prepared.path, MAX_PRESEAL_RECORD_BYTES) {
            Ok(bytes) => bytes,
            Err(PresealError::Storage(StorageFailure::NotFound)) => return Ok(None),
            Err(error) => return Err(error),
        };
        let stored = decode_record(&bytes)?;
        validate_stored(&stored, prepared, &self.enabled, &self.hasher)?;
        self.storage.sync_dir(&prepared.path.parent())?;
        Ok(Some(stored))
    }

    /// Issues or exactly replays one private preseal. `recheck` supplies a
    /// fresh dispatch snapshot after the replay lookup and a second snapshot
    /// after signing. The signer request identity is stable for the exact
    /// payload, independent of the caller's retry ID, so uncertain retries
    /// cannot turn into a new signing operation. Stale returned signatures are
    /// discarded before any storage write. New signatures require dispatch at
    /// the reserved issued_at_ms; recovery retains that original reservation
    /// and can retrieve a completed package later without consuming another use.
    pub fn issue<T: PresealSigner>(
        &mut self,
        signer: &mut T,
        _request_id: SignRequestId,
        prepared: &PreparedPreseal,
        mut recheck: impl FnMut() -> PresealRecheck,
    ) -> Result<PresealOutcome, PresealError> {
        if let Some(stored) = self.existing(prepared)? {
            return Ok(PresealOutcome::Existing(stored));
        }

        let dispatch = recheck();
        if dispatch.signer_epoch != prepared.binding.signer_epoch {
            return Err(PresealError::WrongSignerEpoch);
        }
        if dispatch.fence != prepared.binding.fence {
            return Err(PresealError::FenceMismatch);
        }
        if dispatch.reserved_prefix != prepared.binding.reserved_prefix {
            return Err(PresealError::ReservedPrefixMismatch);
        }
        if dispatch.now_ms < prepared.binding.issued_at_ms {
            return Err(malformed("dispatch time regression"));
        }
        if dispatch.now_ms >= prepared.binding.not_after_ms {
            return Err(PresealError::SignerExpired);
        }
        let request_id = prepared.request_id;
        let package = match signer.recover_preseal(request_id, &prepared.payload)? {
            Some(package) => {
                if dispatch.remaining != package.remaining() {
                    return Err(PresealError::RemainingCountMismatch);
                }
                package
            }
            None => {
                if dispatch.remaining != prepared.binding.remaining_before {
                    return Err(PresealError::RemainingCountMismatch);
                }
                if dispatch.now_ms != prepared.binding.issued_at_ms {
                    return Err(PresealError::DispatchTimeMismatch);
                }
                signer.sign_preseal(request_id, &prepared.payload)?
            }
        };
        if !package.matches_request(
            request_id,
            SignPurpose::LandReceipt,
            prepared.payload.digest,
        ) {
            return Err(PresealError::SignaturePackageMismatch);
        }
        if !remaining_transition_valid(prepared.binding.remaining_before, package.remaining()) {
            return Err(PresealError::RemainingCountMismatch);
        }
        let (_, component_key_ids) = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(
            &prepared.payload.input.header.algorithm,
            &prepared.payload.input.signer_public_key,
        )
        .map_err(|_| PresealError::SignaturePackageMismatch)?;
        if package.verification_key() != prepared.payload.input.signer_public_key
            || package.key_type() != pqvcs_server_identity::sign::RootKeyType::Composite
            || component_key_ids != prepared.payload.input.header.key_ids
        {
            return Err(PresealError::SignaturePackageMismatch);
        }

        let current = recheck();
        if current.signer_epoch != prepared.binding.signer_epoch {
            return Err(PresealError::WrongSignerEpoch);
        }
        if current.fence != prepared.binding.fence {
            return Err(PresealError::FenceMismatch);
        }
        if current.reserved_prefix != prepared.binding.reserved_prefix {
            return Err(PresealError::ReservedPrefixMismatch);
        }
        if current.now_ms < dispatch.now_ms {
            return Err(malformed("recheck time regression"));
        }
        if current.now_ms >= prepared.binding.not_after_ms {
            return Err(PresealError::StaleReturnedSignature);
        }
        if current.remaining != package.remaining() {
            return Err(PresealError::RemainingCountMismatch);
        }

        let unsigned = prepared.payload.bytes.clone();
        let algorithm = prepared.payload.input.header.algorithm.clone();
        let mut stored = StoredPreseal {
            pin: prepared.payload.input.pin,
            seq: prepared.payload.input.seq,
            binding: prepared.binding.clone(),
            remaining_time_ms: prepared.remaining_time_ms,
            remaining_after: package.remaining(),
            payload: unsigned,
            algorithm,
            signature: package.signature().to_vec(),
            payload_digest: prepared.payload.digest,
            signed_digest: Digest48::from_array([0u8; 48]),
        };
        stored.signed_digest = self.hasher.digest(&stored.signed_receipt_bytes()?);
        validate_stored(&stored, prepared, &self.enabled, &self.hasher)?;
        let record = encode_record(&stored)?;

        match self.storage.create_exclusive(&prepared.path, &record) {
            Ok(()) => {
                self.storage.sync_dir(&prepared.path.parent())?;
                Ok(PresealOutcome::Issued(stored))
            }
            Err(StorageFailure::AlreadyExists) => {
                let winner_bytes =
                    read_object(&mut self.storage, &prepared.path, MAX_PRESEAL_RECORD_BYTES)?;
                let winner = decode_record(&winner_bytes)?;
                validate_stored(&winner, prepared, &self.enabled, &self.hasher)?;
                if encode_record(&winner)? == record {
                    self.storage.sync_dir(&prepared.path.parent())?;
                    Ok(PresealOutcome::Existing(winner))
                } else {
                    Err(PresealError::ConflictingWinner)
                }
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// Verifies exact private preseal record bytes against a freshly prepared
/// reservation. This is the handoff primitive for the later fenced-install task.
pub fn verify_stored_record<H: ObjectHasher>(
    bytes: &[u8],
    prepared: &PreparedPreseal,
    enabled: &ProfileSet,
    hasher: &H,
) -> Result<StoredPreseal, PresealError> {
    let stored = decode_record(bytes)?;
    validate_stored(&stored, prepared, enabled, hasher)?;
    Ok(stored)
}

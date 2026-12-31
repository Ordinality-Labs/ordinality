use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_u64, HashAlg, Reader, RecordError, SignedHeader,
};
use pqvcs_server_identity::identity_replay::NativeDigest;

use super::codec::{
    add, content_after_prefix, decode_signed_role, encode_signed_role, end_u, sh_encoded_len,
    validate_hash_b, write_d, Signed, FLOOR_CONTEXT, FLOOR_READ_CONTEXT, MAX_DIGEST_WIDTH,
};
use super::deny_entry::DenyEntry;
use super::verify::{hash_native, pin, scope, VerifyError};

/// A decoded fence floor statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorStatement {
    /// Signed header.
    pub header: SignedHeader,
    /// Fence operator.
    pub operator: [u8; 16],
    /// Authority domain.
    pub domain: [u8; 16],
    /// Deny-entry fence generation.
    pub fence: u64,
    /// Native digest of the exact deny-entry bytes.
    pub deny_hash: Vec<u8>,
    /// Old HWM count.
    pub old_count: u64,
    /// Old HWM end.
    pub old_end: u64,
    /// Old HWM root, 48 or 64 bytes.
    pub old_root: Vec<u8>,
}

type FloorFields = (
    SignedHeader,
    [u8; 16],
    [u8; 16],
    u64,
    Vec<u8>,
    u64,
    u64,
    Vec<u8>,
);

impl FloorStatement {
    fn read_after_tag(r: &mut Reader<'_>) -> Result<FloorFields, RecordError> {
        let header = r.signed_header()?;
        let operator = r.d()?;
        let domain = r.d()?;
        let fence = r.u64()?;
        let deny_hash = validate_hash_b(r.b_max(MAX_DIGEST_WIDTH)?)?;
        let old_count = r.u64()?;
        let old_end = r.u64()?;
        let old_root = validate_hash_b(r.b_max(MAX_DIGEST_WIDTH)?)?;
        Ok((
            header, operator, domain, fence, deny_hash, old_count, old_end, old_root,
        ))
    }

    /// Decodes exactly one floor statement payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(FLOOR_CONTEXT)?;
        let (header, operator, domain, fence, deny_hash, old_count, old_end, old_root) =
            Self::read_after_tag(&mut r)?;
        r.finish()?;
        Ok(Self {
            header,
            operator,
            domain,
            fence,
            deny_hash,
            old_count,
            old_end,
            old_root,
        })
    }

    /// Encodes the canonical floor statement payload, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(FLOOR_CONTEXT);
        self.encode_body(&mut out)?;
        Self::decode(&out)?;
        Ok(out)
    }

    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        self.header.encode(out)?;
        write_d(out, &self.operator)?;
        write_d(out, &self.domain)?;
        put_u64(out, self.fence);
        put_b(out, &self.deny_hash)?;
        put_u64(out, self.old_count);
        put_u64(out, self.old_end);
        put_b(out, &self.old_root)
    }

    /// Decodes `S(floor statement)`.
    pub fn decode_signed(input: &[u8]) -> Result<Signed<Self>, RecordError> {
        decode_signed_role(input, FLOOR_CONTEXT, Self::decode)
    }

    /// Encodes `S(floor statement)`.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, RecordError> {
        encode_signed_role(&self.encode()?, &self.header.algorithm, signature)
    }
}

/// A restart floor-read response: floor fields plus a one-use nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorReadResponse {
    /// Floor statement fields under the distinct floor-read context.
    pub floor: FloorStatement,
    /// The custodian has no floor head. This is reachability only and never
    /// attests that fence zero exists.
    pub empty: bool,
    /// One-use challenge nonce.
    pub nonce: [u8; 16],
}

impl FloorReadResponse {
    /// Decodes exactly one floor-read response payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(FLOOR_READ_CONTEXT)?;
        let (header, operator, domain, fence, deny_hash, old_count, old_end, old_root) =
            FloorStatement::read_after_tag(&mut r)?;
        let empty = r.u64_in(&[0, 1])? == 1;
        let nonce = r.d()?;
        r.finish()?;
        Ok(Self {
            floor: FloorStatement {
                header,
                operator,
                domain,
                fence,
                deny_hash,
                old_count,
                old_end,
                old_root,
            },
            empty,
            nonce,
        })
    }

    /// Encodes the canonical floor-read response payload, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        out.extend_from_slice(FLOOR_READ_CONTEXT);
        self.floor.encode_body(&mut out)?;
        put_u64(&mut out, u64::from(self.empty));
        write_d(&mut out, &self.nonce)?;
        Self::decode(&out)?;
        Ok(out)
    }

    /// Decodes `S(floor-read response)`.
    pub fn decode_signed(input: &[u8]) -> Result<Signed<Self>, RecordError> {
        decode_signed_role(input, FLOOR_READ_CONTEXT, Self::decode)
    }

    /// Encodes `S(floor-read response)`.
    pub fn encode_signed(&self, signature: &[u8]) -> Result<Vec<u8>, RecordError> {
        encode_signed_role(&self.encode()?, &self.floor.header.algorithm, signature)
    }

    #[doc(hidden)]
    pub fn nonce_offset(&self) -> usize {
        let mut at = add(FLOOR_READ_CONTEXT.len(), sh_encoded_len(&self.floor.header));
        at = add(at, 40);
        at = add(at, 8);
        at = add(at, add(4, self.floor.deny_hash.len()));
        at = add(at, 16);
        at = add(at, add(4, self.floor.old_root.len()));
        at = add(at, 8);
        content_after_prefix(at)
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FloorOffsets {
    operator: usize,
    domain: usize,
    fence: usize,
    deny_hash: usize,
    old_count: usize,
    old_end: usize,
    old_root: usize,
}

impl FloorOffsets {
    fn of(statement: &FloorStatement, context_len: usize) -> Self {
        let mut at = add(context_len, sh_encoded_len(&statement.header));
        let operator = content_after_prefix(at);
        at = add(at, 20);
        let domain = content_after_prefix(at);
        at = add(at, 20);
        let fence = end_u(at);
        at = add(at, 8);
        let deny_hash = content_after_prefix(at);
        at = add(at, add(4, statement.deny_hash.len()));
        let old_count = end_u(at);
        at = add(at, 8);
        let old_end = end_u(at);
        at = add(at, 8);
        let old_root = content_after_prefix(at);
        Self {
            operator,
            domain,
            fence,
            deny_hash,
            old_count,
            old_end,
            old_root,
        }
    }
}

/// Fence pins for floor verification.
#[derive(Debug, Clone, Copy)]
pub struct FloorPins<'a> {
    /// Independently pinned operator.
    pub operator: [u8; 16],
    /// Independently pinned domain.
    pub domain: [u8; 16],
    /// Exact profile of the independently pinned floor signing key.
    pub signer_profile: Profile,
    /// Exact algorithm bytes of the independently pinned floor signing key.
    pub signer_algorithm: &'a [u8],
    /// Component Key_IDs of the independently pinned floor signing key.
    pub signer_key_ids: &'a [[u8; 48]],
    /// Native hash used for entry and HWM digests.
    pub native_hash: HashAlg,
    /// Active profiles.
    pub profiles: &'a ProfileSet,
}

pub(crate) fn check_floor_statement_at(
    statement: &FloorStatement,
    pins: &FloorPins<'_>,
    context_len: usize,
) -> Result<FloorOffsets, VerifyError> {
    statement.header.admit(pins.profiles)?;
    let offsets = FloorOffsets::of(statement, context_len);
    if statement.operator != pins.operator {
        return Err(scope("operator", offsets.operator));
    }
    if statement.domain != pins.domain {
        return Err(scope("domain", offsets.domain));
    }
    if statement.header.profile != pins.signer_profile
        || statement.header.algorithm != pins.signer_algorithm
        || statement.header.key_ids != pins.signer_key_ids
    {
        return Err(scope("floorSigner", offsets.operator));
    }
    if statement.deny_hash.len() != pins.native_hash.width() {
        return Err(pin("denyHash", offsets.deny_hash));
    }
    if statement.old_root.len() != pins.native_hash.width() {
        return Err(pin("oldRoot", offsets.old_root));
    }
    Ok(offsets)
}

pub(crate) fn check_floor_statement(
    statement: &FloorStatement,
    pins: &FloorPins<'_>,
) -> Result<FloorOffsets, VerifyError> {
    check_floor_statement_at(statement, pins, FLOOR_CONTEXT.len())
}

fn digest_entry<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    entry: &DenyEntry,
) -> Result<Vec<u8>, VerifyError> {
    hash_native(digester, algorithm, &entry.encode()?)
}

/// Verifies that a floor statement binds the exact next deny entry and chain.
///
/// Fence zero requires `previous == None`; every later fence requires the exact
/// preceding entry. The statement's `denyHash`, count, end and root must equal
/// the entry fields, and the entry's `prevDenyHash` must be the native digest of
/// the exact previous entry bytes.
pub fn check_floor_entry<D: NativeDigest + ?Sized>(
    statement: &FloorStatement,
    entry: &DenyEntry,
    previous: Option<&DenyEntry>,
    pins: &FloorPins<'_>,
    digester: &D,
) -> Result<(), VerifyError> {
    let offsets = check_floor_statement(statement, pins)?;
    if entry.domain != pins.domain
        || entry.old_root.len() != pins.native_hash.width()
        || (entry.fence != 0 && entry.prev_hash.len() != pins.native_hash.width())
    {
        return Err(VerifyError::FenceChain);
    }
    if entry.fence != statement.fence {
        return Err(pin("f", offsets.fence));
    }
    if digest_entry(digester, pins.native_hash, entry)? != statement.deny_hash {
        return Err(pin("denyHash", offsets.deny_hash));
    }
    if entry.old_count != statement.old_count {
        return Err(pin("oldCount", offsets.old_count));
    }
    if entry.old_end != statement.old_end {
        return Err(pin("oldEnd", offsets.old_end));
    }
    if entry.old_root != statement.old_root {
        return Err(pin("oldRoot", offsets.old_root));
    }
    match (entry.fence, previous) {
        (0, None) => {
            if entry.prev_hash.is_empty() {
                Ok(())
            } else {
                Err(VerifyError::FenceChain)
            }
        }
        (0, Some(_)) | (_, None) => Err(VerifyError::FenceChain),
        (_, Some(prev)) => {
            let next = prev.fence.checked_add(1);
            if next != Some(entry.fence) {
                return Err(VerifyError::FenceChain);
            }
            if digest_entry(digester, pins.native_hash, prev)? == entry.prev_hash {
                Ok(())
            } else {
                Err(VerifyError::FenceChain)
            }
        }
    }
}

/// A one-use restart floor-read challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorChallenge {
    /// Expected nonce.
    pub nonce: [u8; 16],
    /// Expiration deadline in milliseconds; the nonce is stale at this time.
    pub expires_ms: u64,
}

/// Verifies a floor-read response against floor pins and its outstanding nonce.
///
/// Chain continuity itself is checked with [`check_floor_entry`] using the
/// entry carried separately; this function binds only the signed answer, the
/// pinned operator/domain/key and the challenge.
pub fn verify_floor_read_response(
    response: &FloorReadResponse,
    pins: &FloorPins<'_>,
    challenge: &FloorChallenge,
    now_ms: u64,
) -> Result<(), VerifyError> {
    check_floor_statement_at(&response.floor, pins, FLOOR_READ_CONTEXT.len())?;
    if response.empty
        && (response.floor.fence != 0
            || response.floor.old_count != 0
            || response.floor.old_end != 0
            || response.floor.deny_hash.iter().any(|byte| *byte != 0)
            || response.floor.old_root.iter().any(|byte| *byte != 0))
    {
        return Err(scope(
            "emptyFloor",
            FloorOffsets::of(&response.floor, FLOOR_READ_CONTEXT.len()).deny_hash,
        ));
    }
    let offset = response.nonce_offset();
    if response.nonce != challenge.nonce {
        return Err(scope("nonce", offset));
    }
    if now_ms >= challenge.expires_ms {
        return Err(VerifyError::StaleNonce { offset });
    }
    Ok(())
}

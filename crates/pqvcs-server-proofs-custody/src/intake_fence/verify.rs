use std::fmt;

use crate::external_pin::PinMismatch;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{HashAlg, Reader, RecordError, SignedHeader, TypedId};
use pqvcs_server_identity::identity_replay::{KeyIdDerivation, NativeDigest};
use pqvcs_wire::signer_roster::Roster;

use super::codec::{
    IntakeOffsets, IntakeResponse, KeyComponent, MonitorTicket, TicketOffsets,
    ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC, ALG_ECDSA_P384, ALG_MLDSA87, COMPOSITE_PUBLIC_BYTES,
    MLDSA_PUBLIC_BYTES,
};
use super::disposition::DispositionError;

/// Exact verification failure for intake and fence evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Canonical codec refusal.
    Codec(RecordError),
    /// A cut or fence pin differs.
    PinMismatch(PinMismatch),
    /// A scope field differs.
    ScopeMismatch {
        /// Logical field name.
        field: &'static str,
        /// Decisive byte offset in the response payload.
        offset: usize,
    },
    /// The operator is absent from the pinned roster.
    UnknownOperator {
        /// Operator named by the statement.
        operator: [u8; 16],
        /// Operator field offset in the statement payload.
        offset: usize,
    },
    /// The challenge nonce has expired and cannot be consumed now.
    StaleNonce {
        /// Nonce field offset in the response payload.
        offset: usize,
    },
    /// Caller supplied no digest implementation for the native algorithm.
    HasherUnavailable,
    /// A Merkle proof is malformed or too short/long.
    InvalidProof,
    /// A Merkle proof computes a different root.
    RootMismatch,
    /// A deny chain is missing or inconsistent.
    FenceChain,
    /// Stop-disposition causal refusal.
    Disposition(DispositionError),
}

impl From<RecordError> for VerifyError {
    fn from(value: RecordError) -> Self {
        Self::Codec(value)
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec(error) => write!(f, "{error}"),
            Self::PinMismatch(error) => write!(
                f,
                "pin mismatch in {} at offset {}",
                error.field, error.offset
            ),
            Self::ScopeMismatch { field, offset } => {
                write!(f, "scope mismatch in {field} at offset {offset}")
            }
            Self::UnknownOperator { .. } => f.write_str("operator is not in the pinned roster"),
            Self::StaleNonce { offset } => write!(f, "stale nonce at offset {offset}"),
            Self::HasherUnavailable => f.write_str("native hasher unavailable"),
            Self::InvalidProof => f.write_str("invalid Merkle inclusion proof"),
            Self::RootMismatch => f.write_str("Merkle inclusion root mismatch"),
            Self::FenceChain => f.write_str("fence deny chain is inconsistent"),
            Self::Disposition(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// External monitor pins shared by ticket and intake-response verification.
#[derive(Debug, Clone, Copy)]
pub struct MonitorPins<'a> {
    /// Independently pinned authority domain.
    pub domain: [u8; 16],
    /// Independently pinned account whose intake tree is checked.
    pub account: [u8; 16],
    /// Externally pinned signer roster.
    pub roster: &'a Roster,
    /// Exact roster epoch.
    pub roster_epoch: u64,
    /// Native intake hash.
    pub native_hash: HashAlg,
    /// Profiles active for the authority domain.
    pub profiles: &'a ProfileSet,
}

pub(super) fn scope(field: &'static str, offset: usize) -> VerifyError {
    VerifyError::ScopeMismatch { field, offset }
}

fn roster_operator<'a>(
    pins: &MonitorPins<'a>,
    operator: [u8; 16],
    epoch: u64,
    epoch_offset: usize,
    operator_offset: usize,
) -> Result<&'a pqvcs_wire::signer_roster::Operator, VerifyError> {
    if epoch != pins.roster_epoch || pins.roster.epoch != epoch {
        return Err(scope("rosterEpoch", epoch_offset));
    }
    pins.roster
        .operators
        .iter()
        .find(|op| op.id == operator)
        .ok_or(VerifyError::UnknownOperator {
            operator,
            offset: operator_offset,
        })
}

/// Parses the exact typed-key forms admitted by the signed-header profiles and
/// returns `(componentAlgorithm, componentPublicKey)` pairs in header order.
fn typed_key_components(typed_pk: &[u8]) -> Result<Vec<KeyComponent<'_>>, VerifyError> {
    let bad = || VerifyError::ScopeMismatch {
        field: "monitorTypedPK",
        offset: 0,
    };
    let mut r = Reader::new(typed_pk);
    let algorithm = r.b().map_err(|_| bad())?;
    let public = r.b().map_err(|_| bad())?;
    r.finish().map_err(|_| bad())?;
    if algorithm.bytes == ALG_MLDSA87 && public.bytes.len() == MLDSA_PUBLIC_BYTES {
        return Ok(vec![(ALG_MLDSA87, public.bytes)]);
    }
    if (algorithm.bytes == ALG_COMPOSITE_RFC || algorithm.bytes == ALG_COMPOSITE_INTERIM)
        && public.bytes.len() == COMPOSITE_PUBLIC_BYTES
    {
        let Some((pq, traditional)) = public.bytes.split_at_checked(MLDSA_PUBLIC_BYTES) else {
            return Err(bad());
        };
        return Ok(vec![(ALG_MLDSA87, pq), (ALG_ECDSA_P384, traditional)]);
    }
    Err(bad())
}

/// Verifies that the signed header's component Key_IDs are exactly those of
/// the operator's externally pinned monitor typed key. This is key binding
/// only; the signature bytes remain a caller-side cryptographic check.
fn check_monitor_key<K: KeyIdDerivation + ?Sized>(
    header: &SignedHeader,
    operator: &pqvcs_wire::signer_roster::Operator,
    keys: &K,
    offset: usize,
) -> Result<(), VerifyError> {
    let components = typed_key_components(&operator.monitor_pk)?;
    if components.len() != header.key_ids.len() {
        return Err(scope("monitorKey", offset));
    }
    for ((algorithm, public), want) in components.iter().zip(header.key_ids.iter()) {
        let got = keys
            .key_id(algorithm, public)
            .ok_or(VerifyError::HasherUnavailable)?;
        if got != *want {
            return Err(scope("monitorKey", offset));
        }
    }
    Ok(())
}

fn check_ticket_scope<'a>(
    ticket: &MonitorTicket,
    pins: &MonitorPins<'a>,
) -> Result<(TicketOffsets, &'a pqvcs_wire::signer_roster::Operator), VerifyError> {
    ticket.header.admit(pins.profiles)?;
    let offsets = TicketOffsets::of(ticket);
    if ticket.domain != pins.domain {
        return Err(scope("domain", offsets.domain));
    }
    if ticket.account != pins.account {
        return Err(scope("account", offsets.account));
    }
    let operator = roster_operator(
        pins,
        ticket.operator,
        ticket.roster_epoch,
        offsets.roster_epoch,
        offsets.operator,
    )?;
    Ok((offsets, operator))
}

pub(super) fn hash_native<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    bytes: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let digest = digester
        .digest(algorithm.name(), bytes)
        .ok_or(VerifyError::HasherUnavailable)?;
    if digest.len() == algorithm.width() {
        Ok(digest)
    } else {
        Err(VerifyError::HasherUnavailable)
    }
}

fn leaf_hash<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    leaf: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let mut input = Vec::with_capacity(leaf.len().saturating_add(1));
    input.push(0);
    input.extend_from_slice(leaf);
    hash_native(digester, algorithm, &input)
}

fn node_hash<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    left: &[u8],
    right: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let mut input = Vec::with_capacity(left.len().saturating_add(right.len()).saturating_add(1));
    input.push(1);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    hash_native(digester, algorithm, &input)
}

/// An RFC 9162 inclusion proof for one intake leaf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    /// Sibling hashes from leaf level upward in RFC 9162 audit-path order.
    pub path: Vec<Vec<u8>>,
}

/// Verifies an RFC 9162 inclusion proof using the caller's native digest.
///
/// The leaf index and tree size are u64 wire values, but the proof length is
/// capped at 64 hashes before allocation-dependent verification because a
/// u64-sized tree has at most 64 levels.
pub fn verify_inclusion<D: NativeDigest + ?Sized>(
    digester: &D,
    algorithm: HashAlg,
    leaf_bytes: &[u8],
    index: u64,
    size: u64,
    proof: &InclusionProof,
    root: &[u8],
) -> Result<(), VerifyError> {
    if index >= size || proof.path.len() > 64 {
        return Err(VerifyError::InvalidProof);
    }
    if root.len() != algorithm.width() || proof.path.iter().any(|p| p.len() != algorithm.width()) {
        return Err(VerifyError::InvalidProof);
    }
    let mut running = leaf_hash(digester, algorithm, leaf_bytes)?;
    let mut f = index;
    let mut s = size.saturating_sub(1);
    for sibling in &proof.path {
        if s == 0 {
            return Err(VerifyError::InvalidProof);
        }
        if !f.is_multiple_of(2) || f == s {
            running = node_hash(digester, algorithm, sibling, &running)?;
            while f.is_multiple_of(2) && f != 0 {
                f = f.checked_div(2).unwrap_or(0);
                s = s.checked_div(2).unwrap_or(0);
            }
        } else {
            running = node_hash(digester, algorithm, &running, sibling)?;
        }
        f = f.checked_div(2).unwrap_or(0);
        s = s.checked_div(2).unwrap_or(0);
    }
    if s != 0 {
        return Err(VerifyError::InvalidProof);
    }
    if running == root {
        Ok(())
    } else {
        Err(VerifyError::RootMismatch)
    }
}

/// Verifies a decoded ticket against external pins and its inclusion proof.
///
/// This verifies exact binding and Merkle evidence, not the signature itself.
pub fn verify_ticket<D: NativeDigest + ?Sized, K: KeyIdDerivation + ?Sized>(
    ticket: &MonitorTicket,
    pins: &MonitorPins<'_>,
    proof: &InclusionProof,
    digester: &D,
    keys: &K,
) -> Result<(), VerifyError> {
    let (offsets, operator) = check_ticket_scope(ticket, pins)?;
    check_monitor_key(&ticket.header, operator, keys, offsets.operator)?;
    if ticket.new_root.alg != pins.native_hash {
        return Err(scope("newRoot", offsets.new_root));
    }
    let leaf = ticket.leaf.encode()?;
    verify_inclusion(
        digester,
        pins.native_hash,
        &leaf,
        ticket.leaf.serial,
        ticket.new_size,
        proof,
        &ticket.new_root.digest,
    )
}

/// Exact challenge and cut pins for a nonce response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntakeChallenge {
    /// Expected lineage.
    pub lineage: [u8; 16],
    /// Expected one-use nonce.
    pub nonce: [u8; 16],
    /// Exact note digest.
    pub note_digest32: [u8; 32],
    /// Exact journal head ID.
    pub j_head: TypedId,
    /// Exact journal cut size.
    pub cut_size: u64,
    /// Exact journal cut root.
    pub cut_root: TypedId,
    /// Exact governing policy ID.
    pub policy: TypedId,
    /// Expiration deadline in milliseconds; the nonce is stale at this time.
    pub expires_ms: u64,
}

pub(super) fn pin(field: &'static str, offset: usize) -> VerifyError {
    VerifyError::PinMismatch(PinMismatch { field, offset })
}

/// Verifies a decoded response's scope, freshness and exact cut pins.
///
/// A wrong journal head, cut size, cut root or policy is specifically a
/// [`PinMismatch`]. Nonce expiry is [`VerifyError::StaleNonce`]; consumption of
/// the nonce is deliberately left to the caller so a failed verification cannot
/// consume it.
pub fn verify_intake_response<K: KeyIdDerivation + ?Sized>(
    response: &IntakeResponse,
    pins: &MonitorPins<'_>,
    challenge: &IntakeChallenge,
    now_ms: u64,
    keys: &K,
) -> Result<(), VerifyError> {
    response.header.admit(pins.profiles)?;
    let offsets = IntakeOffsets::of(response);
    if response.domain != pins.domain {
        return Err(scope("domain", offsets.domain));
    }
    if response.account != pins.account {
        return Err(scope("account", offsets.account));
    }
    let operator = roster_operator(
        pins,
        response.operator,
        response.roster_epoch,
        offsets.roster_epoch,
        offsets.operator,
    )?;
    check_monitor_key(&response.header, operator, keys, offsets.operator)?;
    if response.lineage != challenge.lineage {
        return Err(scope("lineage", offsets.lineage));
    }
    if response.nonce != challenge.nonce {
        return Err(scope("nonce", offsets.nonce));
    }
    if now_ms >= challenge.expires_ms {
        return Err(VerifyError::StaleNonce {
            offset: offsets.nonce,
        });
    }
    if response.intake_root.alg != pins.native_hash {
        return Err(scope("intakeRoot", offsets.intake_root));
    }
    if response.note_digest32 != challenge.note_digest32 {
        return Err(pin("noteDigest32", offsets.note_digest));
    }
    if response.j_head != challenge.j_head {
        return Err(pin("Jhead", offsets.j_head));
    }
    if response.cut_size != challenge.cut_size {
        return Err(pin("cutSize", offsets.cut_size));
    }
    if response.cut_root != challenge.cut_root {
        return Err(pin("cutRoot", offsets.cut_root));
    }
    if response.policy != challenge.policy {
        return Err(pin("policy", offsets.policy));
    }
    Ok(())
}

/// Whether a set of independently valid nonce replies is write-enabling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum QuorumStatus {
    /// At least `q` valid replies from distinct operators in one pinned epoch.
    WriteEnabling,
    /// Too few replies, duplicate operators, mixed epochs or unavailable evidence.
    Unknown,
}

/// Verifies and evaluates a live-write monitor quorum.
///
/// Each reply must independently pass [`verify_intake_response`] for the same
/// challenge. Aggregation is intentionally conservative: fewer than `q`
/// replies, any duplicate operator, any epoch differing from another reply or
/// from the pinned roster epoch is [`QuorumStatus::Unknown`], never partial
/// quorum evidence. Extra distinct valid operators above `q` do not weaken a
/// quorum. Signature bytes and nonce consumption remain caller duties.
#[doc(hidden)]
pub fn verify_intake_quorum<K: KeyIdDerivation + ?Sized>(
    responses: &[IntakeResponse],
    pins: &MonitorPins<'_>,
    challenge: &IntakeChallenge,
    now_ms: u64,
    keys: &K,
) -> Result<QuorumStatus, VerifyError> {
    let count = u64::try_from(responses.len()).unwrap_or(u64::MAX);
    if count < pins.roster.q {
        return Ok(QuorumStatus::Unknown);
    }
    let mut operators = std::collections::BTreeSet::new();
    let mut epoch: Option<u64> = None;
    for response in responses {
        if !operators.insert(response.operator) {
            return Ok(QuorumStatus::Unknown);
        }
        if epoch.is_some_and(|e| e != response.roster_epoch) {
            return Ok(QuorumStatus::Unknown);
        }
        epoch = Some(response.roster_epoch);
    }
    if epoch != Some(pins.roster_epoch) || pins.roster.epoch != pins.roster_epoch {
        return Ok(QuorumStatus::Unknown);
    }
    for response in responses {
        verify_intake_response(response, pins, challenge, now_ms, keys)?;
    }
    Ok(QuorumStatus::WriteEnabling)
}

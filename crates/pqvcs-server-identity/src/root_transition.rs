//! Root-transition encoding helpers for authority event type 11 and capsule
//! section 7 kind 2 (task 1.70).
//!
//! A type-11 `RootActivated` event carries the canonical transition subject
//! `R`, one signature package from the predecessor root and one distinct
//! package from the successor root. Both signatures are over the same
//! `rootdigest/v2` purpose-3 record of `R`. This crate deliberately has no
//! hash or signature implementation: SHA-384 and signature verification are
//! injected through traits, keeping the codec pure, deterministic and sans-I/O.
//!
//! Capsule section 7 kind 2 carries one compact item for every relied-on
//! root transition. [`Section7Kind2::decode_item`] is the strict byte codec;
//! [`check_items`] is the ordering and chain-continuity check for a sequence
//! of already decoded items. Because `check_items` receives typed items rather
//! than one byte slice, its offsets are positions in the offending item's
//! canonical `U(2) || B(body)` encoding.

use std::fmt;

use crate::authority_event::{self, RootPackage};
use crate::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};

const SECTION7_KIND: u64 = 2;
const SECTION7_SEQ_DECISIVE_OFFSET: usize = 19;
const SECTION7_ID_ALG_CONTENT_OFFSET: usize = 24;
const SECTION7_NEXT_EPOCH_BASE_OFFSET: usize = 131;

fn err(kind: WireErrorKind, field: &'static str, offset: usize) -> WireError {
    Reader::err_at(kind, field, offset)
}

fn add(a: usize, b: usize, field: &'static str) -> Result<usize, WireError> {
    a.checked_add(b)
        .ok_or_else(|| err(WireErrorKind::Malformed, field, a))
}

fn translate(mut error: WireError, base: usize) -> WireError {
    error.offset = base.saturating_add(error.offset);
    error
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<(), WireError> {
    let len =
        u32::try_from(bytes.len()).map_err(|_| err(WireErrorKind::Malformed, field, out.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn id_width(alg: &[u8]) -> Option<usize> {
    match alg {
        b"sha384" => Some(48),
        b"sha512" => Some(64),
        _ => None,
    }
}

fn region_ok(bytes: &[u8]) -> bool {
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// The canonical successor-root transition subject `R`.
///
/// The byte encoding is `D(domain) || K(oldRoot) || B(newAlg) ||
/// B(newKey) || K(newRoot) || U(nextEpoch) || ID(lastWitnessedJ) ||
/// B(region)`. `new_alg` and `new_key` must be non-empty, `new_root` must
/// differ from `old_root`, `last_witnessed_j` must be a well-formed `ID`, and
/// `region` must match `[a-z0-9-]{2,32}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionR {
    /// Authority domain (`D`).
    pub domain: [u8; 16],
    /// Predecessor root Key_ID (`K`).
    pub old_root: [u8; 48],
    /// Successor root algorithm (`B`).
    pub new_alg: Vec<u8>,
    /// Successor root public key bytes (`B`).
    pub new_key: Vec<u8>,
    /// Successor root Key_ID (`K`).
    pub new_root: [u8; 48],
    /// Epoch first controlled by the successor root.
    pub next_epoch: u64,
    /// `ID` of the last witnessed journal header.
    pub last_witnessed_j: (Vec<u8>, Vec<u8>),
    /// Region tag, ASCII `[a-z0-9-]{2,32}`.
    pub region: Vec<u8>,
}

/// Builds the canonical byte encoding of `R`.
///
/// Errors use offsets relative to the start of `R` and the same position rules
/// as the nested type-11 decoder. In particular, a repeated successor root is
/// `InvalidValue` at the first content byte of `K(newRoot)`, and a bad region
/// is `InvalidValue` at the first content byte of `B(region)`.
pub fn transition_subject(r: &TransitionR) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    put_b(&mut out, &r.domain, "R.domain")?;
    put_b(&mut out, &r.old_root, "R.oldRoot")?;

    let new_alg_content = add(out.len(), 4, "R.newAlg")?;
    if r.new_alg.is_empty() {
        return Err(err(
            WireErrorKind::InvalidValue,
            "R.newAlg",
            new_alg_content,
        ));
    }
    put_b(&mut out, &r.new_alg, "R.newAlg")?;

    let new_key_content = add(out.len(), 4, "R.newKey")?;
    if r.new_key.is_empty() {
        return Err(err(
            WireErrorKind::InvalidValue,
            "R.newKey",
            new_key_content,
        ));
    }
    put_b(&mut out, &r.new_key, "R.newKey")?;

    let new_root_content = add(out.len(), 4, "R.newRoot")?;
    put_b(&mut out, &r.new_root, "R.newRoot")?;
    if r.new_root == r.old_root {
        return Err(err(
            WireErrorKind::InvalidValue,
            "R.newRoot",
            new_root_content,
        ));
    }
    put_u64(&mut out, r.next_epoch);

    let id_alg_content = add(out.len(), 4, "R.lastWitnessedJ")?;
    let Some(width) = id_width(&r.last_witnessed_j.0) else {
        return Err(err(
            WireErrorKind::InvalidValue,
            "R.lastWitnessedJ",
            id_alg_content,
        ));
    };
    let id_digest_prefix = add(
        id_alg_content,
        r.last_witnessed_j.0.len(),
        "R.lastWitnessedJ",
    )?;
    if r.last_witnessed_j.1.len() != width {
        return Err(err(
            WireErrorKind::Malformed,
            "R.lastWitnessedJ",
            id_digest_prefix,
        ));
    }
    put_b(&mut out, &r.last_witnessed_j.0, "R.lastWitnessedJ")?;
    put_b(&mut out, &r.last_witnessed_j.1, "R.lastWitnessedJ")?;

    let region_content = add(out.len(), 4, "R.region")?;
    if !region_ok(&r.region) {
        return Err(err(WireErrorKind::InvalidValue, "R.region", region_content));
    }
    put_b(&mut out, &r.region, "R.region")?;
    Ok(out)
}

/// Builds the exact `rootdigest/v2` purpose-3 record that both roots sign.
///
/// The record is `tag || U(3) || B(R)`. Hashing those bytes is intentionally
/// left to the caller's cryptographic boundary.
pub fn digest_input(r: &TransitionR) -> Result<Vec<u8>, WireError> {
    rootdigest_v2::encode(RootPurpose::SuccessorRoot, &transition_subject(r)?)
}

/// Injects the SHA-384 implementation needed for `authDigest`.
///
/// The trait is object-safe and synchronous; implementations must be pure with
/// respect to the bytes they are asked to hash.
pub trait AuthDigest {
    /// Returns SHA-384 of `bytes`.
    fn sha384(&self, bytes: &[u8]) -> [u8; 48];
}

#[doc(hidden)]
pub fn root_package_bytes(package: &RootPackage) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    put_b(&mut out, &package.alg, "rootPackage.alg")?;
    put_b(&mut out, &package.index, "rootPackage.index")?;
    put_b(&mut out, &package.sig, "rootPackage.sig")?;
    Ok(out)
}

#[doc(hidden)]
pub fn package_list_bytes(old_package: &[u8], new_package: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&2u32.to_be_bytes());
    out.extend_from_slice(old_package);
    out.extend_from_slice(new_package);
    out
}

/// Encodes one complete authority-event payload of type 11.
///
/// `common` must be the already encoded `Jcommon(11)` prefix: the authority
/// tag, `U(11)`, domain, nonzero sequence and previous-header digest. This
/// function appends `D(J)`, `B(R)`, the two distinct root packages and
/// `K(authDigest)`. `authDigest` is SHA-384 of `L(package)`, where the list
/// count is two and the package items are the canonical package encodings in
/// old-then-new order.
///
/// The assembled event is decoded with [`authority_event::decode`] before it
/// is returned, so every structural or semantic refusal of the type-11 decoder
/// is reproduced by the encoder. Identical packages are additionally refused
/// as `InvalidValue` at the first content byte of `newRootPackage`; accepting
/// one byte string in both slots would not be evidence of both roots.
pub fn encode_type11(
    common: &[u8],
    j: [u8; 16],
    r: &TransitionR,
    old: &RootPackage,
    new: &RootPackage,
    hasher: &dyn AuthDigest,
) -> Result<Vec<u8>, WireError> {
    let r_base = add(common.len(), 24, "R")?;
    let subject = transition_subject(r).map_err(|e| translate(e, r_base))?;
    let old_package = root_package_bytes(old)?;
    let new_package = root_package_bytes(new)?;

    let mut out = Vec::new();
    out.extend_from_slice(common);
    put_b(&mut out, &j, "J")?;
    put_b(&mut out, &subject, "R")?;
    put_b(&mut out, &old_package, "oldRootPackage")?;

    let new_package_content = add(out.len(), 4, "newRootPackage")?;
    if old == new {
        return Err(err(
            WireErrorKind::InvalidValue,
            "newRootPackage",
            new_package_content,
        ));
    }
    put_b(&mut out, &new_package, "newRootPackage")?;

    let auth_digest = hasher.sha384(&package_list_bytes(&old_package, &new_package));
    put_b(&mut out, &auth_digest, "authDigest")?;
    authority_event::decode(&out, &ProfileSet::all())?;
    Ok(out)
}

/// One root-transition entry in capsule section 7 (kind 2).
///
/// The item body is `U(seq) || ID(type11Header) || K(oldRoot) ||
/// K(newRoot) || U(nextEpoch)`. The complete item is `U(2) || B(body)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section7Kind2 {
    /// Sequence of the type-11 journal event relied on.
    pub seq: u64,
    /// `ID` of the type-11 event header.
    pub type11_header: (Vec<u8>, Vec<u8>),
    /// Predecessor root Key_ID.
    pub old_root: [u8; 48],
    /// Successor root Key_ID.
    pub new_root: [u8; 48],
    /// Epoch first controlled by the successor root.
    pub next_epoch: u64,
}

impl Section7Kind2 {
    /// Encodes this item as `U(2) || B(body)`.
    ///
    /// The result is decoded again before being returned. Consequently an
    /// malformed `ID` or equal old/new roots are refused with the same kind,
    /// field and item-relative offset as [`Self::decode_item`].
    pub fn encode_item(&self) -> Result<Vec<u8>, WireError> {
        let mut body = Vec::new();
        put_u64(&mut body, self.seq);
        put_b(&mut body, &self.type11_header.0, "type11Header")?;
        put_b(&mut body, &self.type11_header.1, "type11Header")?;
        put_b(&mut body, &self.old_root, "oldRoot")?;
        put_b(&mut body, &self.new_root, "newRoot")?;
        put_u64(&mut body, self.next_epoch);

        let mut out = Vec::new();
        put_u64(&mut out, SECTION7_KIND);
        put_b(&mut out, &body, "body")?;
        Self::decode_item(&out)?;
        Ok(out)
    }

    /// Strictly decodes one section-7 kind-2 item.
    ///
    /// The kind must be exactly 2 (`InvalidValue` at offset 7 otherwise), the
    /// body must contain exactly the five fields, and no bytes may remain
    /// either inside `B(body)` or after it. Equal old and new roots are
    /// `InvalidValue` at the first content byte of `K(newRoot)`.
    pub fn decode_item(bytes: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        if r.u("kind")? != SECTION7_KIND {
            return Err(r.bad(WireErrorKind::InvalidValue, "kind"));
        }
        let body = r.b("body")?;
        let mut n = Reader::nested(body, r.last_content());
        let seq = n.u("seq")?;
        let type11_header = n.id("type11Header")?;
        let old_root = n.k("oldRoot")?;
        let new_root = n.k("newRoot")?;
        if new_root == old_root {
            return Err(n.bad(WireErrorKind::InvalidValue, "newRoot"));
        }
        let next_epoch = n.u("nextEpoch")?;
        n.finish()?;
        r.finish()?;
        Ok(Self {
            seq,
            type11_header,
            old_root,
            new_root,
            next_epoch,
        })
    }
}

fn encoded_section7_id_len(id: &(Vec<u8>, Vec<u8>)) -> Result<usize, WireError> {
    let Some(width) = id_width(&id.0) else {
        return Err(err(
            WireErrorKind::InvalidValue,
            "type11Header",
            SECTION7_ID_ALG_CONTENT_OFFSET,
        ));
    };
    if id.1.len() != width {
        let digest_prefix = add(SECTION7_ID_ALG_CONTENT_OFFSET, id.0.len(), "type11Header")?;
        return Err(err(WireErrorKind::Malformed, "type11Header", digest_prefix));
    }
    let alg_total = add(4, id.0.len(), "type11Header")?;
    let digest_total = add(4, id.1.len(), "type11Header")?;
    add(alg_total, digest_total, "type11Header")
}

struct ItemPositions {
    old_root_content: usize,
    new_root_content: usize,
    next_epoch_decisive: usize,
}

fn item_positions(item: &Section7Kind2) -> Result<ItemPositions, WireError> {
    let id_len = encoded_section7_id_len(&item.type11_header)?;
    let old_root_content = add(SECTION7_ID_ALG_CONTENT_OFFSET, id_len, "oldRoot")?;
    let new_root_content = add(old_root_content, 52, "newRoot")?;
    let next_epoch_decisive = add(SECTION7_NEXT_EPOCH_BASE_OFFSET, id_len, "nextEpoch")?;
    Ok(ItemPositions {
        old_root_content,
        new_root_content,
        next_epoch_decisive,
    })
}

fn validate_item_shape(item: &Section7Kind2) -> Result<ItemPositions, WireError> {
    let positions = item_positions(item)?;
    if item.new_root == item.old_root {
        return Err(err(
            WireErrorKind::InvalidValue,
            "newRoot",
            positions.new_root_content,
        ));
    }
    Ok(positions)
}

/// Checks the ordering and root-chain continuity of relied-on transitions.
///
/// Every item is first checked for the same value rules as the byte codec.
/// Across adjacent items, `seq` must strictly ascend, the next item's
/// `old_root` must equal the previous item's `new_root`, and `next_epoch`
/// must strictly increase. A repeated or retreating counter is
/// `MonotonicityViolation`; a broken root chain is `ScopeMismatch` at the
/// offending item's `oldRoot` content byte in its canonical item encoding.
/// An empty or one-item slice is trivially well ordered.
pub fn check_items(items: &[Section7Kind2]) -> Result<(), WireError> {
    let mut previous: Option<&Section7Kind2> = None;
    for item in items {
        let positions = validate_item_shape(item)?;
        if let Some(prev) = previous {
            if item.seq <= prev.seq {
                return Err(err(
                    WireErrorKind::MonotonicityViolation,
                    "seq",
                    SECTION7_SEQ_DECISIVE_OFFSET,
                ));
            }
            if item.old_root != prev.new_root {
                return Err(err(
                    WireErrorKind::ScopeMismatch,
                    "oldRoot",
                    positions.old_root_content,
                ));
            }
            if item.next_epoch <= prev.next_epoch {
                return Err(err(
                    WireErrorKind::MonotonicityViolation,
                    "nextEpoch",
                    positions.next_epoch_decisive,
                ));
            }
        }
        previous = Some(item);
    }
    Ok(())
}

/// Which root-package slot a verification result belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerifiedSlot {
    /// The predecessor (`oldRootPackage`) slot.
    Old,
    /// The successor (`newRootPackage`) slot.
    New,
}

/// Injects root signature verification.
///
/// Implementations decide whether `pkg` is a valid signature by `root` over
/// `digest_input`. The trait is deliberately byte-oriented so strict HSS,
/// composite and test verifiers can all be supplied without this crate owning
/// cryptographic code.
pub trait RootSigCheck {
    /// Returns true exactly when `pkg` verifies under `root` for `digest_input`.
    fn verifies(&self, root: &[u8; 48], digest_input: &[u8], pkg: &RootPackage) -> bool;
}

/// A semantic failure in the two root-transition signature packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootTransitionError {
    /// The valid signatures occupy each other's slots, so the predecessor
    /// endorsement is not by the predecessor root.
    WrongPredecessor {
        /// Root expected in the predecessor slot.
        expected_root: [u8; 48],
        /// Root actually identified for that signature, when known.
        actual_root: Option<[u8; 48]>,
    },
    /// The old package does not verify under the old root.
    OldSignatureInvalid,
    /// The new package does not verify under the new root.
    NewSignatureInvalid,
    /// The two package byte strings are identical.
    SamePackage,
}

impl RootTransitionError {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongPredecessor { .. } => "ERR_ROOT_WRONG_PREDECESSOR",
            Self::OldSignatureInvalid => "ERR_ROOT_OLD_SIGNATURE_INVALID",
            Self::NewSignatureInvalid => "ERR_ROOT_NEW_SIGNATURE_INVALID",
            Self::SamePackage => "ERR_ROOT_SAME_PACKAGE",
        }
    }
}

impl fmt::Display for RootTransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for RootTransitionError {}

/// Checks that both required packages verify under their respective roots.
///
/// The predecessor package must verify under `r.old_root` and the successor
/// package under `r.new_root`; a successor-only endorsement is therefore never
/// sufficient. When the old slot fails under the old root but verifies under
/// the new root while the new slot verifies under the old root, the packages
/// are a valid-signature swap and the error is
/// [`RootTransitionError::WrongPredecessor`] rather than a generic signature
/// failure. Otherwise a failure in exactly one slot is reported as that slot's
/// plain invalid variant. The function is pure and keeps no state.
pub fn check_packages(
    r: &TransitionR,
    digest_input: &[u8],
    old: &RootPackage,
    new: &RootPackage,
    c: &dyn RootSigCheck,
) -> Result<(), RootTransitionError> {
    if old == new {
        return Err(RootTransitionError::SamePackage);
    }

    let old_under_old = c.verifies(&r.old_root, digest_input, old);
    let old_under_new = c.verifies(&r.new_root, digest_input, old);
    let new_under_old = c.verifies(&r.old_root, digest_input, new);
    let new_under_new = c.verifies(&r.new_root, digest_input, new);

    if !old_under_old && old_under_new && new_under_old {
        return Err(RootTransitionError::WrongPredecessor {
            expected_root: r.old_root,
            actual_root: Some(r.new_root),
        });
    }
    if !old_under_old {
        return Err(RootTransitionError::OldSignatureInvalid);
    }
    if !new_under_new {
        return Err(RootTransitionError::NewSignatureInvalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests;

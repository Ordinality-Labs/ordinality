//! `pqvcs/checkpoint/v2`: the signed log checkpoint (task 1.14).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.14 and design.md
//! "Checkpoint, merge and E5 evidence" / one-position window (4.3(c)). The
//! payload is the publication leaf and is signed by a log key with usage
//! bit 0 as `S(payload)`; signatures are outside the payload.
//!
//! Checked here: the signed header (profile enabled, algorithm and Key_ID
//! count), the closed `kind`, the external pin (domain, log, kind), the
//! `profile` field against the header, the native hash name and the native
//! root's algorithm, and the exact leaf positions: an Identity anchor uses
//! index 0 and an empty anchor hash; a dependent checkpoint at publication
//! position `i` needs `i > 0`, `anchorIndex = i - 1` and a native-width anchor
//! hash. [`check_cert_kind`] applies `1 << (kind - 1)` to a certificate's
//! kind mask and [`check_successor`] refuses forks and regressions.
//!
//! Left to the verifier: the signature, the time blob, and proofs.
//! The decoder is pure: it computes no hashes and touches no state.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{
    profile_from_id, Reader, SignedHeader, WireError, WireErrorKind,
};

/// Exact tag including its NUL (20 bytes).
pub const TAG: &[u8] = b"pqvcs/checkpoint/v2\0";
/// Largest accepted payload (rule W2).
pub const MAX_BYTES: usize = 262_144;

/// Log kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckpointKind {
    /// 1.
    Repo,
    /// 2.
    Identity,
    /// 3.
    AuthorityJournal,
    /// 4.
    Artifact,
}

impl CheckpointKind {
    /// Maps a wire value.
    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            1 => Some(Self::Repo),
            2 => Some(Self::Identity),
            3 => Some(Self::AuthorityJournal),
            4 => Some(Self::Artifact),
            _ => None,
        }
    }

    /// The certificate kind-mask bit, `1 << (kind - 1)`.
    pub const fn cert_bit(self) -> u64 {
        match self {
            Self::Repo => 1,
            Self::Identity => 1 << 1,
            Self::AuthorityJournal => 1 << 2,
            Self::Artifact => 1 << 3,
        }
    }
}

/// The externally pinned identity of the log being checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointPin {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Log ID.
    pub log: [u8; 16],
    /// Log kind.
    pub kind: CheckpointKind,
}

/// A decoded checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointV2 {
    /// Signed header.
    pub header: SignedHeader,
    /// Domain.
    pub domain: [u8; 16],
    /// Log.
    pub log: [u8; 16],
    /// Kind.
    pub kind: CheckpointKind,
    /// Log profile.
    pub profile: Profile,
    /// Native hash name.
    pub native_hash: Vec<u8>,
    /// Certificate payload ID.
    pub cert: [u8; 48],
    /// Certificate epoch.
    pub epoch: u64,
    /// Tree size.
    pub size: u64,
    /// Native root `ID`.
    pub native_root: (Vec<u8>, Vec<u8>),
    /// Journal cut size.
    pub cut_size: u64,
    /// Journal cut root.
    pub cut_root: (Vec<u8>, Vec<u8>),
    /// Identity size.
    pub identity_size: u64,
    /// Identity root.
    pub identity_root: (Vec<u8>, Vec<u8>),
    /// Heartbeat serial.
    pub heartbeat_serial: u64,
    /// Publication position.
    pub publication_position: u64,
    /// Publication origin.
    pub origin: Vec<u8>,
    /// Anchor index; 0 for the Identity variant.
    pub anchor_index: u64,
    /// Anchor payload hash; empty for the Identity variant.
    pub anchor_payload_hash: Vec<u8>,
    /// Checkpoint time.
    pub checkpoint_ms: u64,
    /// Watermark over the journal prefix `[0, cutSize)`.
    pub covered_through_ms: u64,
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

fn scope(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::ScopeMismatch, field)
}

/// Decodes a checkpoint payload for the pinned log.
pub fn decode(
    bytes: &[u8],
    enabled: &ProfileSet,
    pin: &CheckpointPin,
) -> Result<CheckpointV2, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let header = r.signed_header(enabled)?;
    let domain = r.d("domain")?;
    if domain != pin.domain {
        return Err(scope(&r, "domain"));
    }
    let log = r.d("log")?;
    if log != pin.log {
        return Err(scope(&r, "log"));
    }
    let kind = r.u("kind")?;
    let kind = CheckpointKind::from_u64(kind).ok_or_else(|| invalid(&r, "kind"))?;
    if kind != pin.kind {
        return Err(scope(&r, "kind"));
    }
    let profile_id = r.b("profile")?;
    let profile = profile_from_id(profile_id).ok_or_else(|| invalid(&r, "profile"))?;
    if profile != header.profile {
        return Err(scope(&r, "profile"));
    }
    let native_hash = r.b("nativeHash")?;
    let width = match native_hash {
        b"sha384" => 48,
        b"sha512" => 64,
        _ => return Err(invalid(&r, "nativeHash")),
    };
    let native_hash = native_hash.to_vec();
    let cert = r.k("cert")?;
    let epoch = r.u("epoch")?;
    let size = r.u("size")?;
    let alg_start = r.pos();
    let native_root = r.id("nativeRoot")?;
    if native_root.0 != native_hash {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "nativeRoot",
            alg_start.saturating_add(4),
        ));
    }
    let cut_size = r.u("cutSize")?;
    let cut_root = r.id("cutRoot")?;
    let identity_size = r.u("identitySize")?;
    let identity_root = r.id("identityRoot")?;
    let heartbeat_serial = r.u("heartbeatSerial")?;
    let publication_position = r.u("publicationPosition")?;
    let origin = r.b("origin")?;
    if origin.is_empty() {
        return Err(invalid(&r, "origin"));
    }
    let origin = origin.to_vec();
    let anchor_index = r.u("anchorIndex")?;
    let index_ok = if kind == CheckpointKind::Identity {
        anchor_index == 0
    } else {
        publication_position.checked_sub(1) == Some(anchor_index)
    };
    if !index_ok {
        return Err(invalid(&r, "anchorIndex"));
    }
    let anchor = r.b("anchorPayloadHash")?;
    let anchor_ok = if kind == CheckpointKind::Identity {
        anchor.is_empty()
    } else {
        anchor.len() == width
    };
    if !anchor_ok {
        return Err(invalid(&r, "anchorPayloadHash"));
    }
    let anchor_payload_hash = anchor.to_vec();
    let checkpoint_ms = r.u("checkpointMs")?;
    let covered_through_ms = r.u("coveredThroughMs")?;
    r.finish()?;
    Ok(CheckpointV2 {
        header,
        domain,
        log,
        kind,
        profile,
        native_hash,
        cert,
        epoch,
        size,
        native_root,
        cut_size,
        cut_root,
        identity_size,
        identity_root,
        heartbeat_serial,
        publication_position,
        origin,
        anchor_index,
        anchor_payload_hash,
        checkpoint_ms,
        covered_through_ms,
    })
}

/// Refuses a checkpoint whose kind is not in the certificate's kind mask
/// (`ScopeMismatch`). Offset 0: this compares two decoded values.
pub fn check_cert_kind(checkpoint: &CheckpointV2, cert_kind_mask: u64) -> Result<(), WireError> {
    if cert_kind_mask & checkpoint.kind.cert_bit() == 0 {
        return Err(Reader::err_at(WireErrorKind::ScopeMismatch, "kind", 0));
    }
    Ok(())
}

/// Checks that `next` may follow `prev` for the same log. An identical
/// checkpoint is idempotent. A different root at the same size is a fork
/// (`ScopeMismatch`); a smaller size or cut, or a serial that does not
/// increase, is a `MonotonicityViolation`. Offsets are 0.
pub fn check_successor(prev: &CheckpointV2, next: &CheckpointV2) -> Result<(), WireError> {
    if prev == next {
        return Ok(());
    }
    let at = |kind, field| Reader::err_at(kind, field, 0);
    if prev.domain != next.domain || prev.log != next.log || prev.kind != next.kind {
        return Err(at(WireErrorKind::ScopeMismatch, "log"));
    }
    if next.size < prev.size {
        return Err(at(WireErrorKind::MonotonicityViolation, "size"));
    }
    if next.size == prev.size && next.native_root != prev.native_root {
        return Err(at(WireErrorKind::ScopeMismatch, "nativeRoot"));
    }
    if next.cut_size < prev.cut_size {
        return Err(at(WireErrorKind::MonotonicityViolation, "cutSize"));
    }
    if next.cut_size == prev.cut_size && next.cut_root != prev.cut_root {
        return Err(at(WireErrorKind::ScopeMismatch, "cutRoot"));
    }
    if next.heartbeat_serial <= prev.heartbeat_serial {
        return Err(at(WireErrorKind::MonotonicityViolation, "heartbeatSerial"));
    }
    Ok(())
}

//! `pqvcs/logkeycert/v2`: scoped log key certificate and its root package
//! (task 1.12).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.12 and design.md
//! "Strict root, certificates and scope". The certificate payload `C` is
//! unsigned; `certificate_id = SHA-384(C)` and the package is never hashed to
//! name it. The detached package is `B(C) || B(rootAlgorithm) || B(index) ||
//! B(rootSignature)`.
//!
//! What this module checks and what it leaves to the verifier:
//! - Checked here: every field's grammar, closed scope/kind/usage/rotation
//!   values, `nb < na`, the epoch/previous/rotation-mode shape, the log key
//!   algorithm against the log profile, and for a strict root the exact HSS
//!   framing (`nspk = 0`, `q < 32768`, LM-OTS type 4, LMS type 7, exact
//!   length 1616, package `index` equal to the signature's `q`).
//! - Left to the verifier (it needs hashing or state): recomputing Key_IDs,
//!   the LMS signature itself, epoch contiguity against the prior
//!   certificate, and interval containment against the issuing state.
//! - A profile outside the enabled set is `NotEnabled`, so an inactive
//!   profile never gets authoritative admission.
//!
//! The decoder is pure: it computes no hashes and touches no state.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{
    profile_from_id, Reader, WireError, WireErrorKind, ALG_COMPOSITE_INTERIM, ALG_COMPOSITE_RFC,
    ALG_STRICT,
};

/// Exact tag including its NUL (20 bytes).
pub const TAG: &[u8] = b"pqvcs/logkeycert/v2\0";
/// Largest accepted certificate or package (rule W2).
pub const MAX_BYTES: usize = 262_144;
/// Root-only strict algorithm identifier.
pub const ROOT_ALG_HSS: &[u8] = b"HSS-L1-LMS-SHA256-M32-H15-W8";
/// Exact length of an admitted HSS L=1 H15/W8 signature.
pub const HSS_SIGNATURE_LEN: usize = 1616;
/// Number of one-time leaves in the H15 tree.
pub const HSS_LEAVES: u32 = 32_768;
/// Offset of the LMS tree type inside the HSS signature.
pub const HSS_LMS_TYPE_OFFSET: usize = 1132;

/// Kind mask bit: Repo.
pub const KIND_REPO: u64 = 1;
/// Kind mask bit: Identity.
pub const KIND_IDENTITY: u64 = 1 << 1;
/// Kind mask bit: AuthorityJournal.
pub const KIND_JOURNAL: u64 = 1 << 2;
/// Kind mask bit: Artifact.
pub const KIND_ARTIFACT: u64 = 1 << 3;
/// Usage bit: checkpoint.
pub const USAGE_CHECKPOINT: u64 = 1;
/// Usage bit: land receipt (Repo only).
pub const USAGE_LAND_RECEIPT: u64 = 1 << 1;
/// Usage bit: redacted marker (Repo only).
pub const USAGE_REDACTED_MARKER: u64 = 1 << 2;

const KIND_ALL: u64 = KIND_REPO | KIND_IDENTITY | KIND_JOURNAL | KIND_ARTIFACT;
const USAGE_ALL: u64 = USAGE_CHECKPOINT | USAGE_LAND_RECEIPT | USAGE_REDACTED_MARKER;

/// Certificate scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertScope {
    /// 1: one exact log.
    ExactLog([u8; 16]),
    /// 2: the whole domain, by allowed kind.
    Domain,
}

/// Rotation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationMode {
    /// 0: first certificate.
    First,
    /// 1: normal rotation.
    Normal,
    /// 2: emergency rotation.
    Emergency,
}

/// A decoded certificate payload `C`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogKeyCertV2 {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Scope.
    pub scope: CertScope,
    /// Allowed kind mask.
    pub kind_mask: u64,
    /// Log profile.
    pub log_profile: Profile,
    /// Root Key_ID.
    pub root: [u8; 48],
    /// Root profile.
    pub root_profile: Profile,
    /// Usage bits.
    pub usage: u64,
    /// Hash algorithm name.
    pub hash_alg: Vec<u8>,
    /// Log Key_ID.
    pub log_key_id: [u8; 48],
    /// Log key algorithm.
    pub log_key_alg: Vec<u8>,
    /// Log public key.
    pub log_key: Vec<u8>,
    /// Not before (ms).
    pub not_before_ms: u64,
    /// Not after (ms).
    pub not_after_ms: u64,
    /// Certificate epoch.
    pub epoch: u64,
    /// Previous certificate ID; empty at epoch 0.
    pub previous_certificate_id: Vec<u8>,
    /// Rotation mode.
    pub rotation_mode: RotationMode,
}

/// A decoded detached root package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertPackage {
    /// The exact certificate payload bytes.
    pub payload: Vec<u8>,
    /// The decoded certificate.
    pub cert: LogKeyCertV2,
    /// Root signature algorithm.
    pub root_algorithm: Vec<u8>,
    /// HSS leaf index `q` for a strict root; `None` for composite.
    pub q: Option<u32>,
    /// Root signature bytes.
    pub root_signature: Vec<u8>,
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

fn profile(
    r: &mut Reader<'_>,
    enabled: &ProfileSet,
    field: &'static str,
) -> Result<Profile, WireError> {
    let id = r.b(field)?;
    let profile = profile_from_id(id).ok_or_else(|| invalid(r, field))?;
    if enabled.contains(profile) {
        Ok(profile)
    } else {
        Err(r.bad(WireErrorKind::NotEnabled, field))
    }
}

/// Decodes a certificate payload `C`.
pub fn decode(bytes: &[u8], enabled: &ProfileSet) -> Result<LogKeyCertV2, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    let cert = read_cert(&mut r, enabled)?;
    r.finish()?;
    Ok(cert)
}

fn read_cert(r: &mut Reader<'_>, enabled: &ProfileSet) -> Result<LogKeyCertV2, WireError> {
    r.tag(TAG)?;
    let domain = r.d("domain")?;
    let scope_raw = r.u("scope")?;
    if scope_raw != 1 && scope_raw != 2 {
        return Err(invalid(r, "scope"));
    }
    let log = r.b("log")?;
    let scope = match (scope_raw, log.len()) {
        (2, 0) => CertScope::Domain,
        (1, 16) => {
            let mut id = [0u8; 16];
            id.copy_from_slice(log);
            CertScope::ExactLog(id)
        }
        _ => return Err(invalid(r, "log")),
    };
    let kind_mask = r.u("kindMask")?;
    let one_bit = kind_mask.count_ones() == 1;
    if kind_mask == 0 || kind_mask & !KIND_ALL != 0 || (scope_raw == 1 && !one_bit) {
        return Err(invalid(r, "kindMask"));
    }
    let log_profile = profile(r, enabled, "logProfile")?;
    let root = r.k("root")?;
    let root_profile = profile(r, enabled, "rootProfile")?;
    let usage = r.u("usage")?;
    let repo_only = USAGE_LAND_RECEIPT | USAGE_REDACTED_MARKER;
    if usage == 0 || usage & !USAGE_ALL != 0 || (usage & repo_only != 0 && kind_mask != KIND_REPO) {
        return Err(invalid(r, "usage"));
    }
    let hash_alg = r.b("hashAlg")?;
    if hash_alg != b"sha384" && hash_alg != b"sha512" {
        return Err(invalid(r, "hashAlg"));
    }
    let hash_alg = hash_alg.to_vec();
    let log_key_id = r.k("logKeyID")?;
    let log_key_alg = r.b("logKey.alg")?;
    let alg_ok = match log_profile {
        Profile::Strict => log_key_alg == ALG_STRICT,
        Profile::Default => {
            log_key_alg == ALG_COMPOSITE_RFC || log_key_alg == ALG_COMPOSITE_INTERIM
        }
    };
    if !alg_ok {
        return Err(invalid(r, "logKey.alg"));
    }
    let log_key_alg = log_key_alg.to_vec();
    let log_key = r.b("logKey.key")?;
    if log_key.is_empty() {
        return Err(invalid(r, "logKey.key"));
    }
    let log_key = log_key.to_vec();
    let not_before_ms = r.u("notBeforeMs")?;
    let not_after_ms = r.u("notAfterMs")?;
    if not_before_ms >= not_after_ms {
        return Err(invalid(r, "notAfterMs"));
    }
    let epoch = r.u("epoch")?;
    let previous = r.b("previousCertificateID")?;
    let previous_ok = if epoch == 0 {
        previous.is_empty()
    } else {
        previous.len() == 48
    };
    if !previous_ok {
        return Err(invalid(r, "previousCertificateID"));
    }
    let previous_certificate_id = previous.to_vec();
    let rotation_mode = match (epoch, r.u("rotationMode")?) {
        (0, 0) => RotationMode::First,
        (1.., 1) => RotationMode::Normal,
        (1.., 2) => RotationMode::Emergency,
        _ => return Err(invalid(r, "rotationMode")),
    };
    Ok(LogKeyCertV2 {
        domain,
        scope,
        kind_mask,
        log_profile,
        root,
        root_profile,
        usage,
        hash_alg,
        log_key_id,
        log_key_alg,
        log_key,
        not_before_ms,
        not_after_ms,
        epoch,
        previous_certificate_id,
        rotation_mode,
    })
}

/// Decodes a detached package `B(C) || B(rootAlgorithm) || B(index) ||
/// B(rootSignature)`. Offsets are from the start of the package.
pub fn decode_package(bytes: &[u8], enabled: &ProfileSet) -> Result<CertPackage, WireError> {
    if bytes.len() > MAX_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "package", 0));
    }
    let mut r = Reader::new(bytes);
    let payload = r.b("C")?;
    let mut inner = Reader::nested(payload, r.last_content());
    let cert = read_cert(&mut inner, enabled)?;
    inner.finish()?;
    let payload = payload.to_vec();
    let root_algorithm = r.b("rootAlgorithm")?;
    let strict = cert.root_profile == Profile::Strict;
    let alg_ok = if strict {
        root_algorithm == ROOT_ALG_HSS
    } else {
        root_algorithm == ALG_COMPOSITE_RFC || root_algorithm == ALG_COMPOSITE_INTERIM
    };
    if !alg_ok {
        return Err(invalid(&r, "rootAlgorithm"));
    }
    let root_algorithm = root_algorithm.to_vec();
    let index = r.b("index")?;
    let index_offset = r.last_content();
    let package_q = if strict {
        let mut raw = [0u8; 4];
        if index.len() != 4 {
            return Err(invalid(&r, "index"));
        }
        raw.copy_from_slice(index);
        Some(u32::from_be_bytes(raw))
    } else if index.is_empty() {
        None
    } else {
        return Err(invalid(&r, "index"));
    };
    let signature = r.b("rootSignature")?;
    if signature.is_empty() {
        return Err(invalid(&r, "rootSignature"));
    }
    if let Some(q) = package_q {
        check_hss(signature, r.last_content(), q, index_offset)?;
    }
    let root_signature = signature.to_vec();
    r.finish()?;
    Ok(CertPackage {
        payload,
        cert,
        root_algorithm,
        q: package_q,
        root_signature,
    })
}

/// Checks HSS L=1 framing before any hash work. `base` is the absolute
/// offset of the signature's first byte.
fn check_hss(
    sig: &[u8],
    base: usize,
    package_q: u32,
    index_offset: usize,
) -> Result<(), WireError> {
    let mut s = Reader::nested(sig, base);
    if s.n("hss.nspk")? != 0 {
        return Err(invalid(&s, "hss.nspk"));
    }
    let q = s.n("hss.q")?;
    if q >= HSS_LEAVES {
        return Err(invalid(&s, "hss.q"));
    }
    if q != package_q {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "index",
            index_offset,
        ));
    }
    if s.n("hss.lmotsType")? != 4 {
        return Err(invalid(&s, "hss.lmotsType"));
    }
    if sig.len() < HSS_SIGNATURE_LEN {
        return Err(Reader::err_at(
            WireErrorKind::Truncated,
            "hss",
            base.saturating_add(sig.len()),
        ));
    }
    let lms_type = sig
        .get(HSS_LMS_TYPE_OFFSET..HSS_LMS_TYPE_OFFSET.saturating_add(4))
        .ok_or(Reader::err_at(
            WireErrorKind::Truncated,
            "hss.lmsType",
            base,
        ))?;
    let lms_at = base.saturating_add(HSS_LMS_TYPE_OFFSET);
    if lms_type != [0, 0, 0, 7] {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "hss.lmsType",
            lms_at,
        ));
    }
    if sig.len() > HSS_SIGNATURE_LEN {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "hss.trailing",
            base.saturating_add(HSS_SIGNATURE_LEN),
        ));
    }
    Ok(())
}

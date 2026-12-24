//! New v2 audit-metadata admission grammar (task 1.58, requirement 13.1/5.1).
//!
//! A pure gate over already-decoded facts. It never mutates state: a refusal
//! leaves the caller's durable state untouched. It checks, in this order:
//! region, legacy authority, `workload_id` issuer binding, `Device_ID`
//! issuer binding, absent signed labels, changed path and rename endpoints,
//! then delegation path patterns.
//!
//! Legacy v1 material stays readable: [`Use::ReadOnly`] skips every rule.
//! New authority from a legacy grant is refused with `LegacyLocalGrant`.
//! Refusals carry a field name and index only, never the offending bytes.

use std::collections::BTreeSet;
use std::fmt;

use crate::delegation_v2::valid_workload_id;

/// Largest accepted `path` / `path-pattern` length in bytes.
pub const MAX_PATH_BYTES: usize = 4_096;
/// Length of an issuer-generated `Device_ID`.
pub const DEVICE_ID_LEN: usize = 16;
const ATTEMPT_PREFIX: &[u8] = b"attempt:";

/// Why metadata was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reason {
    /// `workload_id` is not `local:agent` or `attempt:` plus 32 lowercase hex.
    WorkloadGrammar,
    /// `attempt:` ID is zero, or not issued for this domain, repo and run.
    WorkloadNotIssued,
    /// `Device_ID` is zero or not issued by the issuer.
    DeviceId,
    /// A signed `device_label` (or other free-text label) is present.
    SignedLabel,
    /// A path breaks the literal-path rules.
    Path,
    /// Two paths collide under portable comparison.
    PathCollision,
    /// A path pattern breaks the pattern rules.
    PathPattern,
    /// The candidate region differs from the repository region.
    WrongRegion,
    /// A legacy grant tried to act as new authority.
    LegacyLocalGrant,
    /// A rename or add reintroduces a legacy-only path.
    LegacyReintroduced,
}

impl Reason {
    /// Stable machine-readable, field-code-only refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::WrongRegion => "ERR_REGION_MISMATCH",
            Self::LegacyLocalGrant => "ERR_LEGACY_LOCAL_GRANT",
            _ => "ERR_METADATA_PRIVACY",
        }
    }
}

/// A refusal naming the field and the zero-based item index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataError {
    /// Refusal reason.
    pub reason: Reason,
    /// Field name.
    pub field: &'static str,
    /// Zero-based index of the offending list item (0 for scalars).
    pub index: usize,
}

impl MetadataError {
    #[doc(hidden)]
    pub const fn new(reason: Reason, field: &'static str, index: usize) -> Self {
        Self {
            reason,
            field,
            index,
        }
    }
}

impl fmt::Display for MetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at item {}",
            self.reason.code(),
            self.field,
            self.index
        )
    }
}

impl std::error::Error for MetadataError {}

/// What kind of grant carries the metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// A v1 local delegation.
    LegacyV1,
    /// A v2 delegation.
    V2,
}

/// How the metadata is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Historical verification or read.
    ReadOnly,
    /// New authority admission.
    NewAuthority,
}

/// A server-issued workload binding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IssuedWorkload {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository.
    pub repo: [u8; 16],
    /// Run identifier.
    pub run_id: Vec<u8>,
    /// Issued `workload_id` bytes.
    pub workload_id: Vec<u8>,
}

/// One changed path in the candidate's merged tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathChange {
    /// New path.
    Add(Vec<u8>),
    /// Content change at an existing path; the name is unchanged.
    Modify(Vec<u8>),
    /// Removal.
    Delete(Vec<u8>),
    /// Rename; both endpoints are checked.
    Rename {
        /// Old name.
        from: Vec<u8>,
        /// New name.
        to: Vec<u8>,
    },
}

/// The facts to admit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Grant origin.
    pub origin: Origin,
    /// Use.
    pub usage: Use,
    /// Region of the candidate.
    pub region: Vec<u8>,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository.
    pub repo: [u8; 16],
    /// Run identifier.
    pub run_id: Vec<u8>,
    /// Signed `workload_id`.
    pub workload_id: Vec<u8>,
    /// Signed `Device_ID`, when a device is named.
    pub device_id: Option<[u8; DEVICE_ID_LEN]>,
    /// Whether a signed `device_label` field is present.
    pub device_label_present: bool,
    /// Changed paths, in order.
    pub changes: Vec<PathChange>,
    /// Declared scope path patterns.
    pub path_patterns: Vec<Vec<u8>>,
}

/// Pre-state the candidate is checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreState {
    /// Repository region.
    pub region: Vec<u8>,
    /// Workload IDs the server issued.
    pub issued_workloads: Vec<IssuedWorkload>,
    /// Device IDs the issuer generated.
    pub issued_devices: BTreeSet<[u8; DEVICE_ID_LEN]>,
    /// Paths that exist only in legacy history and may break the grammar.
    pub legacy_only_paths: BTreeSet<Vec<u8>>,
    /// Existing valid paths, for collision checks.
    pub existing_paths: Vec<Vec<u8>>,
}

/// Admits `candidate` against `pre`. Pure: no state changes on refusal.
pub fn admit(candidate: &Candidate, pre: &PreState) -> Result<(), MetadataError> {
    if candidate.usage == Use::ReadOnly {
        return Ok(());
    }
    if candidate.region != pre.region {
        return Err(MetadataError::new(Reason::WrongRegion, "region", 0));
    }
    if candidate.origin == Origin::LegacyV1 {
        return Err(MetadataError::new(Reason::LegacyLocalGrant, "origin", 0));
    }
    check_workload(candidate, pre)?;
    check_device(candidate, pre)?;
    check_paths(candidate, pre)?;
    for (index, pattern) in candidate.path_patterns.iter().enumerate() {
        if !valid_path(pattern, true) {
            return Err(MetadataError::new(
                Reason::PathPattern,
                "scope.pathPattern",
                index,
            ));
        }
    }
    Ok(())
}

fn check_workload(candidate: &Candidate, pre: &PreState) -> Result<(), MetadataError> {
    let id = candidate.workload_id.as_slice();
    if !valid_workload_id(id) {
        return Err(MetadataError::new(Reason::WorkloadGrammar, "workloadID", 0));
    }
    let Some(hex) = id.strip_prefix(ATTEMPT_PREFIX) else {
        return Ok(());
    };
    let zero = hex.iter().all(|byte| *byte == b'0');
    let issued = pre.issued_workloads.iter().any(|entry| {
        entry.domain == candidate.domain
            && entry.repo == candidate.repo
            && entry.run_id == candidate.run_id
            && entry.workload_id == id
    });
    if zero || !issued {
        return Err(MetadataError::new(
            Reason::WorkloadNotIssued,
            "workloadID",
            0,
        ));
    }
    Ok(())
}

fn check_device(candidate: &Candidate, pre: &PreState) -> Result<(), MetadataError> {
    if candidate.device_label_present {
        return Err(MetadataError::new(Reason::SignedLabel, "device_label", 0));
    }
    if let Some(id) = candidate.device_id {
        if id == [0; DEVICE_ID_LEN] || !pre.issued_devices.contains(&id) {
            return Err(MetadataError::new(Reason::DeviceId, "deviceID", 0));
        }
    }
    Ok(())
}

fn check_paths(candidate: &Candidate, pre: &PreState) -> Result<(), MetadataError> {
    let mut seen: Vec<Vec<u8>> = pre.existing_paths.clone();
    for (index, change) in candidate.changes.iter().enumerate() {
        match change {
            PathChange::Modify(_) => {}
            PathChange::Add(path) => admit_new_path(path, index, "change.add", pre, &mut seen)?,
            PathChange::Delete(path) => admit_old_path(path, index, "change.delete", pre)?,
            PathChange::Rename { from, to } => {
                admit_old_path(from, index, "change.renameFrom", pre)?;
                admit_new_path(to, index, "change.renameTo", pre, &mut seen)?;
            }
        }
    }
    Ok(())
}

fn admit_old_path(
    path: &[u8],
    index: usize,
    field: &'static str,
    pre: &PreState,
) -> Result<(), MetadataError> {
    if pre.legacy_only_paths.contains(path) || valid_path(path, false) {
        Ok(())
    } else {
        Err(MetadataError::new(Reason::Path, field, index))
    }
}

fn admit_new_path(
    path: &[u8],
    index: usize,
    field: &'static str,
    pre: &PreState,
    seen: &mut Vec<Vec<u8>>,
) -> Result<(), MetadataError> {
    if pre.legacy_only_paths.contains(path) {
        return Err(MetadataError::new(Reason::LegacyReintroduced, field, index));
    }
    if !valid_path(path, false) {
        return Err(MetadataError::new(Reason::Path, field, index));
    }
    let folded = path.to_ascii_lowercase();
    if seen
        .iter()
        .any(|other| other.to_ascii_lowercase() == folded)
    {
        return Err(MetadataError::new(Reason::PathCollision, field, index));
    }
    seen.push(path.to_vec());
    Ok(())
}

#[doc(hidden)]
pub fn valid_path(path: &[u8], pattern: bool) -> bool {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return false;
    }
    path.split(|byte| *byte == b'/')
        .all(|segment| valid_segment(segment, pattern))
}

fn valid_segment(segment: &[u8], pattern: bool) -> bool {
    if segment.is_empty() || segment.ends_with(b".") {
        return false;
    }
    if segment.iter().any(|byte| matches!(byte, b'\\' | 0)) {
        return false;
    }
    if segment.windows(2).any(|pair| pair == b"**") && segment != b"**" {
        return false;
    }
    if segment == b"**" {
        return pattern;
    }
    if segment.eq_ignore_ascii_case(b".git") || segment.eq_ignore_ascii_case(b".ord") {
        return false;
    }
    let stem = segment
        .split(|byte| *byte == b'.')
        .next()
        .unwrap_or(segment);
    !is_device_stem(stem)
}

fn is_device_stem(stem: &[u8]) -> bool {
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_slice(), b"CON" | b"PRN" | b"AUX" | b"NUL") {
        return true;
    }
    match upper.as_slice() {
        [b'C', b'O', b'M', digit] | [b'L', b'P', b'T', digit] => matches!(digit, b'1'..=b'9'),
        _ => false,
    }
}

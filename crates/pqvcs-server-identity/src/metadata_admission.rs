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

use pqvcs_path_guard::{is_hfs_repository_alias, is_repository_alias, is_windows_reserved_device};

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
    const fn new(reason: Reason, field: &'static str, index: usize) -> Self {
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
    if segment.is_empty() || segment.ends_with(b".") || segment.ends_with(b" ") {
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
    !is_repository_alias(segment)
        && !is_hfs_repository_alias(segment)
        && !is_windows_reserved_device(segment)
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, AT-C13: metadata admission refuses exactly.
    use super::*;

    const DOMAIN: [u8; 16] = [1; 16];
    const REPO: [u8; 16] = [2; 16];
    const DEVICE: [u8; 16] = [7; 16];

    fn attempt() -> Vec<u8> {
        b"attempt:0123456789abcdef0123456789abcdef".to_vec()
    }

    fn pre() -> PreState {
        PreState {
            region: b"eu".to_vec(),
            issued_workloads: vec![IssuedWorkload {
                domain: DOMAIN,
                repo: REPO,
                run_id: b"run1".to_vec(),
                workload_id: attempt(),
            }],
            issued_devices: BTreeSet::from([DEVICE]),
            legacy_only_paths: BTreeSet::from([b"old:name.".to_vec()]),
            existing_paths: vec![b"src/Lib.rs".to_vec()],
        }
    }

    fn good() -> Candidate {
        Candidate {
            origin: Origin::V2,
            usage: Use::NewAuthority,
            region: b"eu".to_vec(),
            domain: DOMAIN,
            repo: REPO,
            run_id: b"run1".to_vec(),
            workload_id: attempt(),
            device_id: Some(DEVICE),
            device_label_present: false,
            changes: vec![
                PathChange::Add(b"src/main.rs".to_vec()),
                PathChange::Modify(b"weird\\name".to_vec()),
                PathChange::Rename {
                    from: b"a.txt".to_vec(),
                    to: b"b.txt".to_vec(),
                },
                PathChange::Delete(b"old:name.".to_vec()),
            ],
            path_patterns: vec![b"src/**".to_vec(), b"docs/*.md".to_vec()],
        }
    }

    fn refuse(candidate: &Candidate) -> MetadataError {
        admit(candidate, &pre()).expect_err("must refuse")
    }

    #[test]
    fn positive_candidate_is_admitted() {
        assert_eq!(admit(&good(), &pre()), Ok(()));
    }

    #[test]
    fn local_agent_needs_no_issue() {
        let mut c = good();
        c.workload_id = b"local:agent".to_vec();
        assert_eq!(admit(&c, &pre()), Ok(()));
    }

    #[test]
    fn workload_grammar_and_binding() {
        let cases: [(&[u8], Reason); 3] = [
            (
                b"attempt:0123456789ABCDEF0123456789abcdef",
                Reason::WorkloadGrammar,
            ),
            (
                b"attempt:00000000000000000000000000000000",
                Reason::WorkloadNotIssued,
            ),
            (
                b"attempt:ffffffffffffffffffffffffffffffff",
                Reason::WorkloadNotIssued,
            ),
        ];
        for (id, reason) in cases {
            let mut c = good();
            c.workload_id = id.to_vec();
            assert_eq!(refuse(&c), MetadataError::new(reason, "workloadID", 0));
        }
        let mut other_run = good();
        other_run.run_id = b"run2".to_vec();
        assert_eq!(refuse(&other_run).reason, Reason::WorkloadNotIssued);
        let mut other_repo = good();
        other_repo.repo = [9; 16];
        assert_eq!(refuse(&other_repo).reason, Reason::WorkloadNotIssued);
    }

    #[test]
    fn device_id_and_signed_label() {
        let mut label = good();
        label.device_label_present = true;
        assert_eq!(refuse(&label).reason, Reason::SignedLabel);
        let mut zero = good();
        zero.device_id = Some([0; 16]);
        assert_eq!(refuse(&zero).reason, Reason::DeviceId);
        let mut foreign = good();
        foreign.device_id = Some([8; 16]);
        assert_eq!(refuse(&foreign).reason, Reason::DeviceId);
    }

    #[test]
    fn rename_checks_both_endpoints_with_index() {
        let mut c = good();
        c.changes = vec![
            PathChange::Modify(b"x".to_vec()),
            PathChange::Rename {
                from: b"a.txt".to_vec(),
                to: b"src/CON.txt".to_vec(),
            },
        ];
        assert_eq!(
            refuse(&c),
            MetadataError::new(Reason::Path, "change.renameTo", 1)
        );
        c.changes = vec![PathChange::Rename {
            from: b"bad\\from".to_vec(),
            to: b"ok".to_vec(),
        }];
        assert_eq!(
            refuse(&c),
            MetadataError::new(Reason::Path, "change.renameFrom", 0)
        );
    }

    #[test]
    fn path_rules_reject_each_bad_name() {
        for bad in [
            &b""[..],
            b".",
            b"..",
            b"a/",
            b"/a",
            b"a//b",
            b"dir/.git/x",
            b"x/.ORD",
            b"a\\b",
            b"a\0b",
            b"trail.",
            b"trail ",
            b"dir/space /file",
            ".g\u{131}t".as_bytes(),
            b"GIT~1",
            b"ORD~1",
            ".g\u{200c}it".as_bytes(),
            ".o\u{feff}rd".as_bytes(),
            ".g\u{200c}\u{131}t".as_bytes(),
            b".g\x01it",
            b"nul.txt",
            b"COM0",
            b"LPT0",
            "COM\u{b9}".as_bytes(),
            "LPT\u{b2}".as_bytes(),
            "COM\u{b3}".as_bytes(),
            b"Com9",
            b"lpt1.log",
        ] {
            let mut c = good();
            c.changes = vec![PathChange::Add(bad.to_vec())];
            assert_eq!(refuse(&c).reason, Reason::Path, "{bad:?}");
        }
        let mut long = good();
        long.changes = vec![PathChange::Add(vec![b'a'; MAX_PATH_BYTES + 1])];
        assert_eq!(refuse(&long).reason, Reason::Path);
        let mut edge = good();
        edge.changes = vec![PathChange::Add(vec![b'a'; MAX_PATH_BYTES])];
        assert_eq!(admit(&edge, &pre()), Ok(()));
        let mut com0 = good();
        com0.changes = vec![PathChange::Add(b"com0".to_vec())];
        assert_eq!(refuse(&com0).reason, Reason::Path);
    }

    #[test]
    fn collisions_with_existing_and_within_candidate() {
        let mut c = good();
        c.changes = vec![PathChange::Add(b"src/lib.rs".to_vec())];
        assert_eq!(refuse(&c).reason, Reason::PathCollision);
        c.changes = vec![
            PathChange::Add(b"n/A".to_vec()),
            PathChange::Add(b"n/a".to_vec()),
        ];
        assert_eq!(
            refuse(&c),
            MetadataError::new(Reason::PathCollision, "change.add", 1)
        );
    }

    #[test]
    fn legacy_paths_may_be_removed_never_reintroduced() {
        let mut c = good();
        c.changes = vec![PathChange::Rename {
            from: b"old:name.".to_vec(),
            to: b"fresh".to_vec(),
        }];
        assert_eq!(admit(&c, &pre()), Ok(()));
        c.changes = vec![PathChange::Add(b"old:name.".to_vec())];
        assert_eq!(refuse(&c).reason, Reason::LegacyReintroduced);
        c.changes = vec![PathChange::Delete(b"other.".to_vec())];
        assert_eq!(refuse(&c).reason, Reason::Path);
    }

    #[test]
    fn patterns_allow_only_whole_segment_double_star() {
        for bad in [&b"a**"[..], b"**b/x", b"src/**.rs", b"", b"a\\b", b"x/.git"] {
            let mut c = good();
            c.path_patterns = vec![b"ok".to_vec(), bad.to_vec()];
            assert_eq!(
                refuse(&c),
                MetadataError::new(Reason::PathPattern, "scope.pathPattern", 1),
                "{bad:?}"
            );
        }
        let mut plain = good();
        plain.changes = vec![PathChange::Add(b"a/**/b".to_vec())];
        assert_eq!(refuse(&plain).reason, Reason::Path);
    }

    #[test]
    fn wrong_region_and_legacy_authority() {
        let mut region = good();
        region.region = b"us".to_vec();
        assert_eq!(
            refuse(&region),
            MetadataError::new(Reason::WrongRegion, "region", 0)
        );
        assert_eq!(Reason::WrongRegion.code(), "ERR_REGION_MISMATCH");
        let mut legacy = good();
        legacy.origin = Origin::LegacyV1;
        assert_eq!(refuse(&legacy).reason, Reason::LegacyLocalGrant);
        legacy.usage = Use::ReadOnly;
        legacy.workload_id = b"raw label".to_vec();
        legacy.region = b"zz".to_vec();
        assert_eq!(admit(&legacy, &pre()), Ok(()));
    }

    #[test]
    fn refusal_is_pure_and_names_no_input_bytes() {
        let before = pre();
        let mut c = good();
        c.changes = vec![PathChange::Add(b"secret@mail.com/CON".to_vec())];
        let error = admit(&c, &before).expect_err("refused");
        assert_eq!(before, pre());
        assert_eq!(
            error.to_string(),
            "ERR_METADATA_PRIVACY in change.add at item 0"
        );
    }
}

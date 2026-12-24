//! Shared Git bridge invariant validator used by `ord verify`, mapping replay,
//! and publication proof capture.

use std::collections::{HashMap, HashSet};
use std::fmt;

use pqvcs_kernel::git::{
    git_object_id, parse_commit_body, GitCommitRecord, GitId, GitLink, GitObjectType,
    GitSyncRecord, ObjectFormat, Origin,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::record::op_type;

use super::mapping::Mapping;

/// Parsed, validated fields of a [`GitCommitRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCommit {
    /// The commit's Git tree ID.
    pub tree: GitId,
    /// All parent Git IDs in the commit body, in order.
    pub parents: Vec<GitId>,
    /// Non-boundary parent Git IDs in the commit body, in order.
    pub non_boundary_parents: Vec<GitId>,
    /// Parsed `ord-change` header value, if present and well-formed.
    pub change_header: Option<ChangeId>,
}

/// A bridge invariant violation detected offline on stored bridge records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeViolation {
    /// An object uses a different Git `ObjectFormat` than the repository.
    FormatMismatch {
        /// Human-readable description of the offending object.
        context: String,
        /// The repository's expected object format.
        expected: ObjectFormat,
        /// The offending object's actual format.
        actual: ObjectFormat,
    },
    /// A `GitCommitRecord`'s `origin` disagrees with its sync operation type.
    WrongOrigin {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
        /// The origin required by the operation type.
        expected: Origin,
        /// The record's actual origin.
        actual: Origin,
    },
    /// A `GitCommitRecord`'s `GitId` does not match the hash of its body.
    BodyHashMismatch {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
    },
    /// A `GitCommitRecord`'s body cannot be parsed as a Git commit object.
    UnparseableBody {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
        /// Decode failure detail.
        detail: String,
    },
    /// A `boundary_parents` entry has the wrong format or is absent from `parsed.parents`.
    InvalidBoundaryParent {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
    },
    /// Non-boundary mapped parents do not equal `change.parents` in exact order.
    ParentMismatch {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
    },
    /// A `GitSyncRecord` lists a child before one of its non-boundary parents.
    ChildBeforeParent,
    /// Two commit records map the same `GitId` to different revisions.
    DuplicateGitIdClaim {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
    },
    /// A newly exported commit is missing its `ord-change` header.
    MissingChangeHeader {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
    },
    /// A commit's `ord-change` header disagrees with its revision's `ChangeId`.
    ChangeHeaderMismatch {
        /// The offending commit record's `ObjectId`.
        commit_id: ObjectId,
    },
    /// A `GitSyncRecord`'s `revisions` list disagrees with its operation type or commits.
    InvalidSyncRevisions {
        /// Human-readable reason for the mismatch.
        reason: &'static str,
    },
}

impl BridgeViolation {
    /// Static message suitable for [`pqvcs_cli_core::CliError::GitData`].
    pub fn git_data_message(&self) -> &'static str {
        match self {
            Self::FormatMismatch { .. } => {
                "a Git bridge record uses an inconsistent Git object format"
            }
            Self::WrongOrigin { .. } => {
                "a Git commit record has an origin that disagrees with its sync operation"
            }
            Self::BodyHashMismatch { .. } => {
                "a Git commit record has a Git_ID that does not match its body"
            }
            Self::UnparseableBody { .. } => "a Git commit record has an unparseable commit body",
            Self::InvalidBoundaryParent { .. } => {
                "a Git commit record lists an invalid boundary parent"
            }
            Self::ParentMismatch { .. } => {
                "a Git commit record has mapped parents that do not match its revision"
            }
            Self::ChildBeforeParent => "a Git sync record lists a child before its parent",
            Self::DuplicateGitIdClaim { .. } => {
                "a Git commit maps to multiple revisions in the operation log"
            }
            Self::MissingChangeHeader { .. } => {
                "a newly exported Git commit record is missing its ord-change header"
            }
            Self::ChangeHeaderMismatch { .. } => {
                "a Git commit record has an ord-change header that does not match its revision"
            }
            Self::InvalidSyncRevisions { reason } => reason,
        }
    }
}

impl fmt::Display for BridgeViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FormatMismatch {
                context,
                expected,
                actual,
            } => write!(
                f,
                "{context} uses Git object format {actual:?} instead of {expected:?}"
            ),
            Self::WrongOrigin {
                commit_id,
                expected,
                actual,
            } => write!(
                f,
                "git commit record {} has origin {actual:?} instead of {expected:?}",
                commit_id.render()
            ),
            Self::BodyHashMismatch { commit_id } => write!(
                f,
                "git commit record {} has a Git_ID that doesn't match its body",
                commit_id.render()
            ),
            Self::UnparseableBody { commit_id, detail } => write!(
                f,
                "git commit record {} has a commit body that doesn't parse: {detail}",
                commit_id.render()
            ),
            Self::InvalidBoundaryParent { commit_id } => write!(
                f,
                "git commit record {} names a boundary parent not present in its commit body",
                commit_id.render()
            ),
            Self::ParentMismatch { commit_id } => write!(
                f,
                "git commit record {} has mapped parents that aren't the revision's parents in order",
                commit_id.render()
            ),
            Self::ChildBeforeParent => {
                write!(f, "git sync record lists a child before its parent")
            }
            Self::DuplicateGitIdClaim { commit_id } => write!(
                f,
                "git commit record {} maps its Git_ID to two revisions",
                commit_id.render()
            ),
            Self::MissingChangeHeader { commit_id } => write!(
                f,
                "git commit record {} is missing an ord-change header on a newly exported commit",
                commit_id.render()
            ),
            Self::ChangeHeaderMismatch { commit_id } => write!(
                f,
                "git commit record {} has an ord-change header that doesn't match its revision's Change_ID",
                commit_id.render()
            ),
            Self::InvalidSyncRevisions { reason } => write!(f, "{reason}"),
        }
    }
}

/// Checks that `actual` agrees with `expected`, initializing `expected` on first observation.
pub fn check_object_format(
    expected: &mut Option<ObjectFormat>,
    actual: ObjectFormat,
    context: impl Into<String>,
) -> Result<(), BridgeViolation> {
    match *expected {
        Some(expected_format) if expected_format != actual => {
            Err(BridgeViolation::FormatMismatch {
                context: context.into(),
                expected: expected_format,
                actual,
            })
        }
        Some(_) => Ok(()),
        None => {
            *expected = Some(actual);
            Ok(())
        }
    }
}

/// Returns the `Origin` required for commits inside an operation of `operation_type`.
pub fn expected_origin(operation_type: u64) -> Option<Origin> {
    match operation_type {
        op_type::GIT_IMPORT => Some(Origin::Observed),
        op_type::GIT_EXPORT => Some(Origin::Exported),
        _ => None,
    }
}

/// Validates `sync.revisions` against `operation_type` and the decoded `commits`.
pub fn validate_sync_revisions(
    operation_type: u64,
    sync: &GitSyncRecord,
    commits: &[GitCommitRecord],
) -> Result<(), BridgeViolation> {
    match operation_type {
        op_type::GIT_IMPORT
            if sync.revisions.len() != commits.len()
                || sync
                    .revisions
                    .iter()
                    .zip(commits)
                    .any(|(rev, commit)| rev != &commit.revision) =>
        {
            return Err(BridgeViolation::InvalidSyncRevisions {
                reason: "git import sync record revisions do not match its commits in order",
            });
        }
        op_type::GIT_EXPORT if !sync.revisions.is_empty() => {
            return Err(BridgeViolation::InvalidSyncRevisions {
                reason: "git export sync record must not list created revisions",
            });
        }
        _ => {}
    }
    Ok(())
}

/// Validates a single [`GitCommitRecord`] against all core bridge invariants.
///
/// Checks:
/// 1. `ObjectFormat` consistency against `expected_format`
/// 2. `commit.origin` agreement with `expected_origin`
/// 3. Git commit body hash matches `commit.id`
/// 4. Commit body parses cleanly
/// 5. Every `boundary_parents` entry has matching `ObjectFormat` and appears in `parsed.parents`
/// 6. Every non-boundary parent is mapped in `mapping` and mapped parents equal `change.parents` in exact order (unmapped non-boundary parents present in `sync_git_ids` yield `ChildBeforeParent`, others yield `ParentMismatch`)
/// 7. `ord-change` header equals `change.id` whenever present, and is required for newly exported commits
/// 8. `commit.id` is not already claimed by a different revision in `mapping` or `extra_claims`
#[allow(clippy::too_many_arguments)]
pub fn validate_commit_record(
    commit_id: &ObjectId,
    commit: &GitCommitRecord,
    expected_format: &mut Option<ObjectFormat>,
    expected_origin: Option<Origin>,
    change: &Change,
    mapping: &Mapping,
    extra_claims: Option<&HashMap<GitId, ObjectId>>,
    sync_git_ids: Option<&HashSet<GitId>>,
) -> Result<ValidatedCommit, BridgeViolation> {
    check_object_format(
        expected_format,
        commit.id.format(),
        format!("git commit record {}", commit_id.render()),
    )?;
    if let Some(expected) = expected_origin {
        if commit.origin != expected {
            return Err(BridgeViolation::WrongOrigin {
                commit_id: commit_id.clone(),
                expected,
                actual: commit.origin,
            });
        }
    }
    let computed = git_object_id(
        commit.id.format(),
        GitObjectType::Commit,
        commit.body.as_slice(),
    );
    if computed != commit.id {
        return Err(BridgeViolation::BodyHashMismatch {
            commit_id: commit_id.clone(),
        });
    }
    let parsed = parse_commit_body(commit.id.format(), &commit.body).map_err(|e| {
        BridgeViolation::UnparseableBody {
            commit_id: commit_id.clone(),
            detail: e.to_string(),
        }
    })?;
    for boundary in commit.boundary_parents() {
        if boundary.format() != commit.id.format() || !parsed.parents.contains(boundary) {
            return Err(BridgeViolation::InvalidBoundaryParent {
                commit_id: commit_id.clone(),
            });
        }
    }
    let boundary_set: HashSet<&GitId> = commit.boundary_parents().iter().collect();
    let non_boundary_parents: Vec<GitId> = parsed
        .parents
        .iter()
        .filter(|parent| !boundary_set.contains(*parent))
        .cloned()
        .collect();
    let mut mapped_parents = Vec::with_capacity(non_boundary_parents.len());
    let mut unmapped_parents = Vec::new();
    for parent in &non_boundary_parents {
        if let Some(revision) = mapping.revision_for_git(parent) {
            mapped_parents.push(revision.clone());
        } else {
            unmapped_parents.push(parent);
        }
    }
    if mapped_parents != change.parents {
        return Err(BridgeViolation::ParentMismatch {
            commit_id: commit_id.clone(),
        });
    }
    if !unmapped_parents.is_empty() {
        if let Some(sync_git_ids) = sync_git_ids {
            if unmapped_parents
                .iter()
                .any(|parent| sync_git_ids.contains(*parent))
            {
                return Err(BridgeViolation::ChildBeforeParent);
            }
        }
        return Err(BridgeViolation::ParentMismatch {
            commit_id: commit_id.clone(),
        });
    }
    let existing_claim = mapping
        .revision_for_git(&commit.id)
        .or_else(|| extra_claims.and_then(|claims| claims.get(&commit.id)));
    if existing_claim.is_some_and(|revision| revision != &commit.revision) {
        return Err(BridgeViolation::DuplicateGitIdClaim {
            commit_id: commit_id.clone(),
        });
    }
    if let Some(header_id) = parsed.ord_change {
        if header_id != change.id {
            return Err(BridgeViolation::ChangeHeaderMismatch {
                commit_id: commit_id.clone(),
            });
        }
    } else if commit.origin == Origin::Exported
        && mapping.git_for_revision(&commit.revision).is_none()
    {
        return Err(BridgeViolation::MissingChangeHeader {
            commit_id: commit_id.clone(),
        });
    }
    Ok(ValidatedCommit {
        tree: parsed.tree,
        parents: parsed.parents,
        non_boundary_parents,
        change_header: parsed.ord_change,
    })
}

/// Validates that none of `non_boundary_parents` appears later in the same sync record.
pub fn validate_parent_order(
    non_boundary_parents: &[GitId],
    sync_git_ids: &HashSet<GitId>,
    mapping: &Mapping,
) -> Result<(), BridgeViolation> {
    if non_boundary_parents
        .iter()
        .any(|parent| sync_git_ids.contains(parent) && mapping.revision_for_git(parent).is_none())
    {
        return Err(BridgeViolation::ChildBeforeParent);
    }
    Ok(())
}

/// Validates that a reachable [`GitLink`] matches the repository `ObjectFormat`.
pub fn validate_git_link(
    link_id: &ObjectId,
    link: &GitLink,
    expected_format: &mut Option<ObjectFormat>,
) -> Result<(), BridgeViolation> {
    check_object_format(
        expected_format,
        link.id.format(),
        format!("git link {}", link_id.render()),
    )
}

#[cfg(test)]
mod tests {
    use pqvcs_kernel::git::HeadState;
    use pqvcs_kernel::hash::HashAlgorithm;

    use super::*;

    const FORMAT: ObjectFormat = ObjectFormat::Sha1;

    fn oid(tag: u8) -> ObjectId {
        ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag])
    }

    fn make_change(tag: u8, parents: Vec<ObjectId>) -> Change {
        Change {
            id: ChangeId([tag; 16]),
            parents,
            predecessors: Vec::new(),
            tree: oid(200),
            description: b"msg\n".to_vec(),
            time: 0,
        }
    }

    fn make_body(
        format: ObjectFormat,
        parents: &[GitId],
        change_header: Option<ChangeId>,
        message: &str,
    ) -> Vec<u8> {
        let tree = git_object_id(format, GitObjectType::Tree, b"");
        let mut body = format!("tree {}\n", hex::encode(tree.bytes()));
        for parent in parents {
            body.push_str(&format!("parent {}\n", hex::encode(parent.bytes())));
        }
        body.push_str(
            "author Test <test@example.invalid> 0 +0000\n\
             committer Test <test@example.invalid> 0 +0000\n",
        );
        if let Some(id) = change_header {
            body.push_str(&format!("ord-change {}\n", id.render()));
        }
        body.push_str(&format!("\n{message}\n"));
        body.into_bytes()
    }

    #[test]
    fn validates_boundary_parents_and_non_boundary_parent_order() {
        let mut mapping = Mapping::empty();
        let mut claims = HashMap::new();
        let mut format = Some(FORMAT);

        let p1_rev = oid(1);
        let p1_body = make_body(FORMAT, &[], None, "parent 1");
        let p1_git = git_object_id(FORMAT, GitObjectType::Commit, &p1_body);
        let p1_rec = GitCommitRecord::new(
            p1_git.clone(),
            p1_body,
            p1_rev.clone(),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        mapping.add_commit(&oid(11), &p1_rec);
        claims.insert(p1_git.clone(), p1_rev.clone());

        let p2_rev = oid(2);
        let p2_body = make_body(FORMAT, &[], None, "parent 2");
        let p2_git = git_object_id(FORMAT, GitObjectType::Commit, &p2_body);
        let p2_rec = GitCommitRecord::new(
            p2_git.clone(),
            p2_body,
            p2_rev.clone(),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        mapping.add_commit(&oid(12), &p2_rec);
        claims.insert(p2_git.clone(), p2_rev.clone());

        // Child has Git parents [p1, p2], with p2 marked as a boundary parent, so only p1 is in change.parents.
        let child_change = make_change(3, vec![p1_rev.clone()]);
        let child_rev = oid(3);
        let child_body = make_body(FORMAT, &[p1_git.clone(), p2_git.clone()], None, "child");
        let child_git = git_object_id(FORMAT, GitObjectType::Commit, &child_body);
        let child_rec = GitCommitRecord::with_boundary_parents(
            child_git,
            child_body,
            child_rev,
            Origin::Observed,
            vec![],
            vec![p2_git],
        )
        .unwrap();

        let validated = validate_commit_record(
            &oid(13),
            &child_rec,
            &mut format,
            Some(Origin::Observed),
            &child_change,
            &mapping,
            Some(&claims),
            None,
        )
        .unwrap();
        assert_eq!(validated.non_boundary_parents, vec![p1_git]);
    }

    #[test]
    fn rejects_boundary_parent_absent_from_body() {
        let mapping = Mapping::empty();
        let claims = HashMap::new();
        let mut format = Some(FORMAT);
        let change = make_change(1, vec![]);
        let body = make_body(FORMAT, &[], None, "root");
        let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
        let bogus_parent = GitId::new(FORMAT, &[0xaa; 20]).unwrap();
        let rec = GitCommitRecord::with_boundary_parents(
            git,
            body,
            oid(1),
            Origin::Observed,
            vec![],
            vec![bogus_parent],
        )
        .unwrap();

        let err = validate_commit_record(
            &oid(10),
            &rec,
            &mut format,
            Some(Origin::Observed),
            &change,
            &mapping,
            Some(&claims),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, BridgeViolation::InvalidBoundaryParent { .. }));
    }

    #[test]
    fn enforces_change_header_on_new_exports_and_optional_on_reexports() {
        let mut mapping = Mapping::empty();
        let claims = HashMap::new();
        let mut format = Some(FORMAT);
        let change = make_change(7, vec![]);
        let rev = oid(7);

        let body_no_header = make_body(FORMAT, &[], None, "export");
        let git_no_header = git_object_id(FORMAT, GitObjectType::Commit, &body_no_header);
        let new_export = GitCommitRecord::new(
            git_no_header.clone(),
            body_no_header.clone(),
            rev.clone(),
            Origin::Exported,
            vec![],
        )
        .unwrap();
        let err = validate_commit_record(
            &oid(20),
            &new_export,
            &mut format,
            Some(Origin::Exported),
            &change,
            &mapping,
            Some(&claims),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, BridgeViolation::MissingChangeHeader { .. }));

        // Once the revision has an existing observed mapping, re-exporting without a header is allowed.
        let observed = GitCommitRecord::new(
            git_no_header,
            body_no_header,
            rev.clone(),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        mapping.add_commit(&oid(21), &observed);
        validate_commit_record(
            &oid(20),
            &new_export,
            &mut format,
            Some(Origin::Exported),
            &change,
            &mapping,
            Some(&claims),
            None,
        )
        .unwrap();

        // A wrong header is always rejected.
        let body_wrong_header = make_body(FORMAT, &[], Some(ChangeId([99; 16])), "bad");
        let git_wrong_header = git_object_id(FORMAT, GitObjectType::Commit, &body_wrong_header);
        let bad_export = GitCommitRecord::new(
            git_wrong_header,
            body_wrong_header,
            rev,
            Origin::Exported,
            vec![],
        )
        .unwrap();
        let err = validate_commit_record(
            &oid(22),
            &bad_export,
            &mut format,
            Some(Origin::Exported),
            &change,
            &mapping,
            Some(&claims),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, BridgeViolation::ChangeHeaderMismatch { .. }));
    }

    #[test]
    fn validates_sync_revisions_and_object_format_and_origin() {
        let mut format = Some(ObjectFormat::Sha1);
        let sha256_link = GitLink {
            id: GitId::new(ObjectFormat::Sha256, &[1; 32]).unwrap(),
        };
        assert!(matches!(
            validate_git_link(&oid(1), &sha256_link, &mut format),
            Err(BridgeViolation::FormatMismatch { .. })
        ));

        let body = make_body(FORMAT, &[], None, "sync");
        let git = git_object_id(FORMAT, GitObjectType::Commit, &body);
        let rec = GitCommitRecord::new(git, body, oid(1), Origin::Observed, vec![]).unwrap();
        let import_sync_bad = GitSyncRecord::new(
            FORMAT,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![oid(10)],
            vec![],
        )
        .unwrap();
        assert!(matches!(
            validate_sync_revisions(
                op_type::GIT_IMPORT,
                &import_sync_bad,
                std::slice::from_ref(&rec)
            ),
            Err(BridgeViolation::InvalidSyncRevisions { .. })
        ));

        let export_sync_bad = GitSyncRecord::new(
            FORMAT,
            HeadState::Unborn(b"refs/heads/main".to_vec()),
            vec![],
            vec![],
            vec![oid(1)],
        )
        .unwrap();
        assert!(matches!(
            validate_sync_revisions(op_type::GIT_EXPORT, &export_sync_bad, &[]),
            Err(BridgeViolation::InvalidSyncRevisions { .. })
        ));
    }

    #[test]
    fn rejects_unmapped_non_boundary_parents_and_preserves_order_diagnostics() {
        let mut mapping = Mapping::empty();
        let mut claims = HashMap::new();
        let mut format = Some(FORMAT);

        let mapped_rev = oid(1);
        let mapped_body = make_body(FORMAT, &[], None, "mapped parent");
        let mapped_git = git_object_id(FORMAT, GitObjectType::Commit, &mapped_body);
        let mapped_rec = GitCommitRecord::new(
            mapped_git.clone(),
            mapped_body,
            mapped_rev.clone(),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        mapping.add_commit(&oid(11), &mapped_rec);
        claims.insert(mapped_git.clone(), mapped_rev.clone());

        let unmapped_parent = GitId::new(FORMAT, &[0x42; 20]).unwrap();
        let in_sync_parent = GitId::new(FORMAT, &[0x43; 20]).unwrap();

        // 1. Sole unmapped non-boundary parent with sync_git_ids = None -> ParentMismatch.
        let root_change = make_change(2, vec![]);
        let forged_body = make_body(
            FORMAT,
            std::slice::from_ref(&unmapped_parent),
            None,
            "forged",
        );
        let forged_git = git_object_id(FORMAT, GitObjectType::Commit, &forged_body);
        let forged_rec = GitCommitRecord::new(
            forged_git.clone(),
            forged_body.clone(),
            oid(2),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        let err = validate_commit_record(
            &oid(12),
            &forged_rec,
            &mut format,
            Some(Origin::Observed),
            &root_change,
            &mapping,
            Some(&claims),
            None,
        )
        .unwrap_err();
        assert!(matches!(err, BridgeViolation::ParentMismatch { .. }));

        // 2. Sole unmapped non-boundary parent absent from sync_git_ids -> ParentMismatch.
        let sync_git_ids: HashSet<GitId> =
            [forged_git, in_sync_parent.clone()].into_iter().collect();
        let err = validate_commit_record(
            &oid(12),
            &forged_rec,
            &mut format,
            Some(Origin::Observed),
            &root_change,
            &mapping,
            Some(&claims),
            Some(&sync_git_ids),
        )
        .unwrap_err();
        assert!(matches!(err, BridgeViolation::ParentMismatch { .. }));

        // 3. Same unmapped parent recorded in boundary_parents -> Ok.
        let boundary_rec = GitCommitRecord::with_boundary_parents(
            git_object_id(FORMAT, GitObjectType::Commit, &forged_body),
            forged_body,
            oid(2),
            Origin::Observed,
            vec![],
            vec![unmapped_parent.clone()],
        )
        .unwrap();
        let validated = validate_commit_record(
            &oid(13),
            &boundary_rec,
            &mut format,
            Some(Origin::Observed),
            &root_change,
            &mapping,
            Some(&claims),
            Some(&sync_git_ids),
        )
        .unwrap();
        assert!(validated.non_boundary_parents.is_empty());

        // 4. Unmapped parent present in sync_git_ids with empty change.parents -> ChildBeforeParent.
        let ooo_body = make_body(FORMAT, std::slice::from_ref(&in_sync_parent), None, "ooo");
        let ooo_git = git_object_id(FORMAT, GitObjectType::Commit, &ooo_body);
        let ooo_rec =
            GitCommitRecord::new(ooo_git, ooo_body, oid(3), Origin::Observed, vec![]).unwrap();
        let err = validate_commit_record(
            &oid(14),
            &ooo_rec,
            &mut format,
            Some(Origin::Observed),
            &root_change,
            &mapping,
            Some(&claims),
            Some(&sync_git_ids),
        )
        .unwrap_err();
        assert_eq!(err, BridgeViolation::ChildBeforeParent);

        // 5. Out-of-order sync record with non-empty change.parents -> ParentMismatch first.
        let child_with_parent = make_change(3, vec![oid(99)]);
        let err = validate_commit_record(
            &oid(14),
            &ooo_rec,
            &mut format,
            Some(Origin::Observed),
            &child_with_parent,
            &mapping,
            Some(&claims),
            Some(&sync_git_ids),
        )
        .unwrap_err();
        assert!(matches!(err, BridgeViolation::ParentMismatch { .. }));

        // 6. Valid mapped parent combined with an extra unmapped non-boundary parent -> ParentMismatch.
        let mixed_change = make_change(4, vec![mapped_rev]);
        let mixed_body = make_body(
            FORMAT,
            &[mapped_git.clone(), unmapped_parent],
            None,
            "mixed forged",
        );
        let mixed_git = git_object_id(FORMAT, GitObjectType::Commit, &mixed_body);
        let mixed_rec =
            GitCommitRecord::new(mixed_git, mixed_body, oid(4), Origin::Observed, vec![]).unwrap();
        let err = validate_commit_record(
            &oid(15),
            &mixed_rec,
            &mut format,
            Some(Origin::Observed),
            &mixed_change,
            &mapping,
            Some(&claims),
            Some(&sync_git_ids),
        )
        .unwrap_err();
        assert!(matches!(err, BridgeViolation::ParentMismatch { .. }));

        // 7. Valid mapped parent combined with an extra unmapped parent in sync_git_ids -> ChildBeforeParent.
        let mixed_ooo_body = make_body(FORMAT, &[mapped_git, in_sync_parent], None, "mixed ooo");
        let mixed_ooo_git = git_object_id(FORMAT, GitObjectType::Commit, &mixed_ooo_body);
        let mixed_ooo_rec = GitCommitRecord::new(
            mixed_ooo_git,
            mixed_ooo_body,
            oid(5),
            Origin::Observed,
            vec![],
        )
        .unwrap();
        let err = validate_commit_record(
            &oid(16),
            &mixed_ooo_rec,
            &mut format,
            Some(Origin::Observed),
            &mixed_change,
            &mapping,
            Some(&claims),
            Some(&sync_git_ids),
        )
        .unwrap_err();
        assert_eq!(err, BridgeViolation::ChildBeforeParent);
    }
}

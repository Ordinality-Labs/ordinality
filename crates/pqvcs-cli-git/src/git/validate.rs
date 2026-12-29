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

fn object_format_label(format: ObjectFormat) -> &'static str {
    match format {
        ObjectFormat::Sha1 => "SHA-1",
        ObjectFormat::Sha256 => "SHA-256",
    }
}

fn origin_label(origin: Origin) -> &'static str {
    match origin {
        Origin::Exported => "exported",
        Origin::Observed => "observed",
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
                "{context} uses Git object format {} instead of {}",
                object_format_label(*actual),
                object_format_label(*expected),
            ),
            Self::WrongOrigin {
                commit_id,
                expected,
                actual,
            } => write!(
                f,
                "git commit record {} has origin {} instead of {}",
                commit_id.render(),
                origin_label(*actual),
                origin_label(*expected),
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
    if let Some(expected) = expected_origin
        && commit.origin != expected
    {
        return Err(BridgeViolation::WrongOrigin {
            commit_id: commit_id.clone(),
            expected,
            actual: commit.origin,
        });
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
    if !unmapped_parents.is_empty() {
        if let Some(sync_git_ids) = sync_git_ids
            && unmapped_parents
                .iter()
                .any(|parent| sync_git_ids.contains(*parent))
        {
            return Err(BridgeViolation::ChildBeforeParent);
        }
        return Err(BridgeViolation::ParentMismatch {
            commit_id: commit_id.clone(),
        });
    }
    if mapped_parents != change.parents {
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

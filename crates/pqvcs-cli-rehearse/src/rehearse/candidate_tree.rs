//! Turns a candidate head into its tree integrated onto the pinned base,
//! inside the disposable store (`docs/m9/design.md` section 2.2, steps 1-2).
//!
//! Git commits are converted with the import conversion into the overlay.
//! ord revisions are read from the repository and merged in the overlay.

use pqvcs_cli_bridge_api::rehearse::RehearseGitTreeConverter;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ConflictOrigin;
use pqvcs_kernel::store::ObjectStore;

use super::git_probe::GitAccess;
use crate::commands::integrate::{empty_tree_id, load_change, merge_base_tree};
use crate::error::CliError;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::merge_trees_with_cache;

/// A candidate integrated onto the base.
pub(super) struct Integrated {
    /// The integrated tree. Holds conflict entries when `conflicts` is not empty.
    pub(super) tree: ObjectId,
    /// Paths that conflict with the base, sorted.
    pub(super) conflicts: Vec<Vec<u8>>,
}

enum Side<'a> {
    Ord,
    Git(Box<dyn RehearseGitTreeConverter + 'a>),
}

/// Loads candidates against one pinned base.
pub(super) struct Loader<'a> {
    out: &'a dyn ObjectStore,
    hash: HashAlgorithm,
    base_head: String,
    base_tree: ObjectId,
    side: Side<'a>,
}

fn kind_error(base_is_ord: bool) -> CliError {
    let kind = |ord| {
        if ord {
            "an ord revision"
        } else {
            "a Git commit"
        }
    };
    CliError::Rehearse(format!(
        "the candidate is {} but the base is {}; pass a --base of the candidate's kind",
        kind(!base_is_ord),
        kind(base_is_ord)
    ))
}

impl<'a> Loader<'a> {
    /// Reads the base head (an ord revision `alg:hex` or a Git commit).
    pub(super) fn new(
        repo: &'a Repo,
        out: &'a dyn ObjectStore,
        git: &'a GitAccess,
        base_head: &str,
    ) -> Result<Self, CliError> {
        let hash = repo.config().hash;
        if base_head.contains(':') {
            let rev = ObjectId::parse(base_head)?;
            let base_tree = load_change(out, &rev)?.tree;
            return Ok(Self {
                out,
                hash,
                base_head: base_head.to_owned(),
                base_tree,
                side: Side::Ord,
            });
        }
        let GitAccess::Ready(ctx) = git else {
            return Err(CliError::Rehearse(
                "the base is a Git commit, but Git cannot be read here".to_owned(),
            ));
        };
        let converter = ctx.open_tree_converter(repo, out, base_head)?;
        let base_tree = converter.base_tree().clone();
        Ok(Self {
            out,
            hash,
            base_head: base_head.to_owned(),
            base_tree,
            side: Side::Git(converter),
        })
    }

    /// The base tree.
    pub(super) fn base_tree(&self) -> &ObjectId {
        &self.base_tree
    }

    /// Integrates `head` onto the base: its own merge base with the base is
    /// the common ancestor, as the Trail did with `git merge-tree`.
    pub(super) fn integrate(
        &mut self,
        cache: &mut TreeCache<'_>,
        head: &str,
    ) -> Result<Integrated, CliError> {
        let (merge_base_tree_id, candidate_tree) = match &mut self.side {
            Side::Ord => {
                if !head.contains(':') {
                    return Err(kind_error(true));
                }
                let rev = ObjectId::parse(head)?;
                let candidate_tree = load_change(self.out, &rev)?.tree;
                let base_rev = ObjectId::parse(&self.base_head)?;
                let base = merge_base_tree(cache, self.hash, &base_rev, &rev)?;
                (base, candidate_tree)
            }
            Side::Git(converter) => {
                if head.contains(':') {
                    return Err(kind_error(false));
                }
                let converted = converter.convert_commit(head)?;
                let base = match converted.merge_base_tree {
                    Some(tree) => tree,
                    None => empty_tree_id(self.out)?,
                };
                (base, converted.candidate_tree)
            }
        };
        let merged = merge_trees_with_cache(
            cache,
            self.hash,
            &merge_base_tree_id,
            &self.base_tree,
            &candidate_tree,
            ConflictOrigin::Merge,
        )?;
        Ok(Integrated {
            tree: merged.tree,
            conflicts: merged.conflicts,
        })
    }
}

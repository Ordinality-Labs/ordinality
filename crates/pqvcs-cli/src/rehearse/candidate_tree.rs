//! Turns a candidate head into its tree integrated onto the pinned base,
//! inside the disposable store (`docs/m9/design.md` section 2.2, steps 1-2).
//!
//! Git commits are converted with the import conversion into the overlay.
//! ord revisions are read from the repository and merged in the overlay.

use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::ConflictOrigin;
use pqvcs_kernel::store::ObjectStore;

use super::git_probe::{exit_status, run, text, GitAccess, GitCtx};
use crate::commands::integrate::{empty_tree_id_in, load_change_from, merge_base_tree};
use crate::error::CliError;
use crate::git::config::{self, GitConfig};
use crate::git::import::{convert_git_tree, Converted};
use crate::git::objects::CatFile;
use crate::repo::Repo;
use crate::wc::tree::TreeCache;
use crate::wc::tree_merge::merge_trees;

/// A candidate integrated onto the base.
pub(super) struct Integrated {
    /// The integrated tree. Holds conflict entries when `conflicts` is not empty.
    pub(super) tree: ObjectId,
    /// Paths that conflict with the base, sorted.
    pub(super) conflicts: Vec<Vec<u8>>,
}

struct GitSide<'a> {
    ctx: &'a GitCtx,
    cfg: GitConfig,
    reader: CatFile,
    base_commit: String,
    base_converted: Converted,
}

enum Side<'a> {
    Ord,
    Git(Box<GitSide<'a>>),
}

/// Loads candidates against one pinned base.
pub(super) struct Loader<'a> {
    repo: &'a Repo,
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

fn git_id(ctx: &GitCtx, hex_id: &str) -> Result<GitId, CliError> {
    hex::decode(hex_id)
        .ok()
        .and_then(|bytes| GitId::new(ctx.format, &bytes).ok())
        .ok_or(CliError::GitData("malformed Git object id"))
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
            let base_tree = load_change_from(out, &rev)?.tree;
            return Ok(Self {
                repo,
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
        let cfg = config::read_uncached(&ctx.git)?;
        let mut reader = CatFile::start(&ctx.git)?;
        let commit = git_id(ctx, base_head)?;
        let tree = commit_tree(ctx, base_head)?;
        let base_converted = convert_git_tree(
            out,
            hash,
            repo,
            &ctx.git,
            &cfg,
            &mut reader,
            &tree,
            None,
            &commit,
        )?;
        Ok(Self {
            repo,
            out,
            hash,
            base_head: base_head.to_owned(),
            base_tree: base_converted.tree.clone(),
            side: Side::Git(Box::new(GitSide {
                ctx,
                cfg,
                reader,
                base_commit: base_head.to_owned(),
                base_converted,
            })),
        })
    }

    /// The base tree.
    pub(super) fn base_tree(&self) -> &ObjectId {
        &self.base_tree
    }

    /// Integrates `head` onto the base: its own merge base with the base is
    /// the common ancestor, as the Trail did with `git merge-tree`.
    pub(super) fn integrate(&mut self, head: &str) -> Result<Integrated, CliError> {
        let (merge_base_tree_id, candidate_tree) = match &mut self.side {
            Side::Ord => {
                if !head.contains(':') {
                    return Err(kind_error(true));
                }
                let rev = ObjectId::parse(head)?;
                let candidate_tree = load_change_from(self.out, &rev)?.tree;
                let base_rev = ObjectId::parse(&self.base_head)?;
                let mut cache = TreeCache::new(self.out);
                let base = merge_base_tree(&mut cache, self.hash, &base_rev, &rev)?;
                (base, candidate_tree)
            }
            Side::Git(git) => {
                let GitSide {
                    ctx,
                    cfg,
                    reader,
                    base_commit,
                    base_converted,
                } = &mut **git;
                if head.contains(':') {
                    return Err(kind_error(false));
                }
                let commit = git_id(ctx, head)?;
                let tree = commit_tree(ctx, head)?;
                let converted = convert_git_tree(
                    self.out,
                    self.hash,
                    self.repo,
                    &ctx.git,
                    cfg,
                    reader,
                    &tree,
                    Some(base_converted),
                    &commit,
                )?;
                let base = match merge_base(ctx, base_commit, head)? {
                    Some(id) if id == *base_commit => base_converted.tree.clone(),
                    Some(id) => {
                        let mb_commit = git_id(ctx, &id)?;
                        let mb_tree = commit_tree(ctx, &id)?;
                        convert_git_tree(
                            self.out,
                            self.hash,
                            self.repo,
                            &ctx.git,
                            cfg,
                            reader,
                            &mb_tree,
                            Some(base_converted),
                            &mb_commit,
                        )?
                        .tree
                    }
                    None => empty_tree_id_in(self.out)?,
                };
                (base, converted.tree)
            }
        };
        let merged = merge_trees(
            self.out,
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

fn commit_tree(ctx: &GitCtx, commit: &str) -> Result<GitId, CliError> {
    let peeled = format!("{commit}^{{tree}}");
    let out = run(&ctx.git, &["rev-parse", "--verify", "--quiet", &peeled])?;
    git_id(ctx, &text(&out))
}

fn merge_base(ctx: &GitCtx, base: &str, head: &str) -> Result<Option<String>, CliError> {
    match run(&ctx.git, &["merge-base", base, head]) {
        Ok(out) => Ok(Some(text(&out))),
        Err(error) if exit_status(&error) == Some(1) => Ok(None),
        Err(error) => Err(error),
    }
}

//! Concise top-level subcommand descriptions for [`TopCommand`].

use super::TopCommand;
use crate::cli::help::HOSTED_ABOUT;

impl TopCommand {
    pub(in crate::cli) const fn about(self) -> &'static str {
        match self {
            Self::Init => "Create a repository in the current or target directory",
            Self::Clone => "Clone a Git repository and initialize Ordinality colocation in one step",
            Self::Fetch => {
                "Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality"
            }
            Self::Pull => {
                "Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)"
            }
            Self::Push => {
                "Export local changes, push to a Git remote, and sync updated remote-tracking refs"
            }
            Self::Status => "Show what changed in the working copy",
            Self::Context => "Show a read-only, budget-capped repository orientation packet",
            Self::Diff => "Show line-level changes in the working copy or between revisions",
            Self::Show => "Show revision metadata, signer provenance, and diff output",
            Self::RangeDiff => {
                "Compare two revision ranges or a revision against its predecessor using Change_IDs"
            }
            Self::Save => "Describe the current change and start a new one",
            Self::Branch => "List, create, move, or delete named branches",
            Self::Switch => "Switch the working copy onto a branch or revision",
            Self::Edit => "Position the working copy directly on a revision for in-place editing",
            Self::Next => "Step the working-copy parent forward to a child revision",
            Self::Prev => "Step the working-copy parent backward to a parent revision",
            Self::Stash => "Stash, list, pop, or drop uncommitted working-copy edits",
            Self::Describe => "Update the description of a revision",
            Self::Squash => "Fold changes from one revision into another",
            Self::Absorb => {
                "Conservatively fold unambiguous hunks into their originating ancestor revisions"
            }
            Self::Fix => "Format matching files across mutable revisions in one signed operation",
            Self::Split => "Partition a revision into two sequential revisions by path or hunk",
            Self::Abandon => {
                "Remove revisions from the active history and reparent their children"
            }
            Self::Rebase => "Rebase revisions onto a new destination, preserving conflicts",
            Self::Merge => "Merge two or more revisions into a multi-parent change",
            Self::Duplicate => {
                "Copy revisions with new Change_IDs, optionally onto a new destination"
            }
            Self::CherryPick => "Replay revisions linearly onto the active branch or working copy",
            Self::Revert => "Create inverse commits that undo the changes of one or more revisions",
            Self::Resolve => "Inspect and resolve working-copy conflicts",
            Self::Restore => "Take files back from another revision",
            Self::Clean => {
                "Preview or remove ignored and oversized untracked artifacts from the working copy"
            }
            Self::Shelve => {
                "Park and reapply uncommitted working-copy edits as named local shelves"
            }
            Self::Apply => "Apply unified diff patches to the working copy",
            Self::Undo => "Take back the last step, files included",
            Self::Redo => "Redo the last undone step, files included",
            Self::Log => "List revisions or operations",
            Self::Evolog => "Show the predecessor evolution history of a change",
            Self::Op => {
                "Inspect signed operations and compare repository views between operations"
            }
            Self::Who => "Show this computer's key, or who changed a path",
            Self::Verify => "Check the whole repository offline",
            Self::Provenance => {
                "Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)"
            }
            Self::Gc => "Pack loose objects into compressed packfiles and clean up stale files",
            Self::Doctor => {
                "Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix)"
            }
            Self::Config => "Inspect or update repository configuration in `.ord/config`",
            Self::Proof => "Create, warrant, verify, protect, or show proof bundles",
            Self::Bundle => "Create, verify, or import signed offline history bundles",
            Self::Version => "Identify this Ordinality binary",
            Self::Agent => "Run a command (a coding agent) under its own key",
            Self::Hosted => HOSTED_ABOUT,
            Self::Git => {
                "Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository"
            }
            Self::Sparse => "Manage Git sparse-checkout patterns in a colocated repository",
            Self::Pr => {
                "Check readiness and manage pull/merge requests across GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, and Bitbucket Data Center (gh, glab, tea, az)"
            }
            Self::File => "Inspect files at any revision without modifying the working copy",
            Self::Blame => {
                "Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)"
            }
            Self::Archive => {
                "Export a reproducible `.tar`, `.tar.gz`, or `.zip` source archive from a revision (read-only)"
            }
            Self::Tag => {
                "Create, list, inspect, verify, or delete lightweight, annotated, and signed tags"
            }
            Self::Key => "Export, list, label, and manage local trust for signer keys",
            Self::Rehearse => "Rehearse integrating several candidates without changing anything",
            Self::Bisect => {
                "Binary-search revision history to isolate a regression without recording operations"
            }
            Self::Workspace => {
                "Add, list, forget, or update linked workspaces sharing this repository"
            }
            Self::Completions => {
                "Generate shell completion scripts for bash, zsh, fish, or powershell"
            }
            Self::Bugreport => {
                "Generate a sanitized diagnostic bundle for bug reports (read-only)"
            }
        }
    }
}

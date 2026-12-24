//! Help `about` metadata for two-stage [`super::TopCommand`] dispatch.

use clap::Command as ClapCommand;

use super::TopCommand;

impl TopCommand {
    pub(super) fn apply_about(self, cmd: ClapCommand) -> ClapCommand {
        match self {
            Self::Init => cmd
                .about("Create a repository in the current or target directory")
                .long_about(None),
            Self::Status => cmd
                .about("Show what changed in the working copy")
                .long_about(None),
            Self::Diff => cmd
                .about("Show line-level changes in the working copy or between revisions")
                .long_about(None),
            Self::Show => cmd
                .about("Show revision metadata, signer provenance, and diff output")
                .long_about(None),
            Self::RangeDiff => cmd
                .about("Compare two revision ranges or a revision against its predecessor using Change_IDs")
                .long_about(None),
            Self::Save => cmd
                .about("Describe the current change and start a new one")
                .long_about(None),
            Self::Describe => cmd
                .about("Update the description of a revision")
                .long_about(None),
            Self::Squash => cmd
                .about("Fold changes from one revision into another")
                .long_about(None),
            Self::Split => cmd
                .about("Partition a revision into two sequential revisions by path")
                .long_about(None),
            Self::Abandon => cmd
                .about("Remove revisions from the active history and reparent their children")
                .long_about(None),
            Self::Rebase => cmd
                .about("Rebase revisions onto a new destination, preserving conflicts")
                .long_about(None),
            Self::Merge => cmd
                .about("Merge two or more revisions into a multi-parent change")
                .long_about(None),
            Self::Duplicate => cmd
                .about("Copy revisions with new Change_IDs, optionally onto a new destination")
                .long_about(None),
            Self::Resolve => cmd
                .about("Inspect and resolve working-copy conflicts")
                .long_about(None),
            Self::Restore => cmd
                .about("Take files back from another revision")
                .long_about(None),
            Self::Shelve => cmd
                .about("Park and reapply uncommitted working-copy edits as named local shelves")
                .long_about(None),
            Self::Apply => cmd
                .about("Apply unified diff patches to the working copy")
                .long_about(None),
            Self::Undo => cmd
                .about("Take back the last step, files included")
                .long_about(None),
            Self::Redo => cmd
                .about("Redo the last undone step, files included")
                .long_about(None),
            Self::Log => cmd.about("List revisions or operations").long_about(None),
            Self::Evolog => cmd
                .about("Show the predecessor evolution history of a change")
                .long_about(None),
            Self::Op => cmd
                .about("Inspect signed operations and compare repository views between operations")
                .long_about(None),
            Self::Who => cmd
                .about("Show this computer's key, or who changed a path")
                .long_about(None),
            Self::Verify => cmd
                .about("Check the whole repository offline")
                .long_about(None),
            Self::Provenance => cmd
                .about("Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)")
                .long_about(None),
            Self::Gc => cmd
                .about("Pack loose objects into compressed packfiles and clean up stale files")
                .long_about(None),
            Self::Doctor => cmd
                .about("Check local environment, repository health, stranded work, and stale locks (read-only)")
                .long_about(None),
            Self::Config => cmd
                .about("Inspect or update repository configuration in `.ord/config`")
                .long_about(None),
            Self::Proof => cmd
                .about("Create, warrant, verify, protect, or show proof bundles")
                .long_about(None),
            Self::Version => cmd
                .about("Identify this Ordinality binary")
                .long_about(None),
            Self::Agent => cmd
                .about("Run a command (a coding agent) under its own key")
                .long_about(None),
            Self::Hosted => cmd
                .about("Manage local-only enrollment pins, signed policies, and sync gates (no remote server)")
                .long_about("Manage local-only enrollment pins, signed policies, and sync gates (no remote server).\n\nThese subcommands manage local pins and policy state and never contact a remote host."),
            Self::Git => cmd
                .about("Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository")
                .long_about(None),
            Self::File => cmd
                .about("Inspect files at any revision without modifying the working copy")
                .long_about(None),
            Self::Blame => cmd
                .about("Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)")
                .long_about(None),
            Self::Branch => cmd
                .about("Create, list, move, or delete local branches")
                .long_about(None),
            Self::Switch => cmd
                .about("Switch branches or detach HEAD at a revision")
                .long_about(None),
            Self::Tag => cmd
                .about("Create, list, or delete lightweight tags")
                .long_about(None),
            Self::Key => cmd
                .about("Export, list, label, and manage local trust for signer keys")
                .long_about(None),
            Self::Rehearse => cmd
                .about("Rehearse integrating several candidates without changing anything")
                .long_about(None),
            Self::Completions => cmd
                .about("Generate shell completion scripts for bash, zsh, fish, or powershell")
                .long_about(None),
            Self::Bugreport => cmd
                .about("Generate a sanitized diagnostic bundle for bug reports (read-only)")
                .long_about(None),
        }
    }
}

//! CLI argument definition for `ord rebase`.

use clap::{ArgAction, ArgGroup, Args};

/// Arguments of `ord rebase`.
#[derive(Debug, Default, Args)]
#[command(
    group(
        ArgGroup::new("selection")
            .args(["revision", "source", "branch"])
    ),
    group(
        ArgGroup::new("placement")
            .args(["destination", "insert_after", "insert_before"])
    ),
    group(
        ArgGroup::new("base_mode")
            .args(["interactive", "autosquash"])
            .multiple(true)
    ),
    group(
        ArgGroup::new("mode")
            .args([
                "destination",
                "insert_after",
                "insert_before",
                "interactive",
                "autosquash",
                "exec",
                "continue_rebase",
                "abort",
            ])
            .multiple(true)
            .required(true)
    )
)]
pub struct RebaseArgs {
    /// Rebase only this revision; its descendants are rebased onto its parents.
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Rebase this revision and all of its descendants.
    #[arg(short = 's', long = "source", value_name = "REV")]
    pub source: Option<String>,
    /// Rebase the whole branch containing this revision relative to the destination.
    #[arg(short = 'b', long = "branch", value_name = "REV")]
    pub branch: Option<String>,
    /// Destination revision(s) to rebase onto (may be repeated).
    #[arg(
        short = 'd',
        long = "destination",
        value_name = "DEST",
        num_args = 1..,
        action = ArgAction::Append
    )]
    pub destination: Vec<String>,
    /// Splice moved revision(s) immediately after REV, reparenting REV's children onto the moved tip.
    #[arg(short = 'A', long = "insert-after", value_name = "REV")]
    pub insert_after: Option<String>,
    /// Splice moved revision(s) immediately before REV, reparenting REV onto the moved tip.
    #[arg(short = 'B', long = "insert-before", value_name = "REV")]
    pub insert_before: Option<String>,
    /// Edit a linear stack plan interactively in your configured editor.
    #[arg(
        short = 'i',
        long = "interactive",
        conflicts_with_all = ["insert_after", "insert_before", "continue_rebase", "abort", "dry_run"]
    )]
    pub interactive: bool,
    /// Base revision for interactive or `--autosquash` rebase (`ord rebase -i <BASE>` / `ord rebase --autosquash <BASE>`).
    #[arg(value_name = "BASE", requires = "base_mode")]
    pub base: Option<String>,
    /// Automatically reorder and mark `fixup!`/`squash!` commits below their targets.
    #[arg(
        long = "autosquash",
        conflicts_with_all = ["no_autosquash", "insert_after", "insert_before", "continue_rebase", "abort", "dry_run"]
    )]
    pub autosquash: bool,
    /// Disable automatic reordering of `fixup!`/`squash!` commits (overrides `rebase.auto_squash`).
    #[arg(long = "no-autosquash", conflicts_with = "autosquash")]
    pub no_autosquash: bool,
    /// Run a shell command after each rebased commit (may be repeated); pauses on failure.
    #[arg(long = "exec", value_name = "CMD", action = ArgAction::Append, conflicts_with_all = ["insert_after", "insert_before", "continue_rebase", "abort", "dry_run"])]
    pub exec: Vec<String>,
    /// Resume a paused interactive or `--exec` rebase after editing or resolving conflicts.
    #[arg(long = "continue", conflicts_with_all = ["abort", "destination", "insert_after", "insert_before", "revision", "source", "branch", "dry_run"])]
    pub continue_rebase: bool,
    /// Abort a paused interactive or `--exec` rebase and restore the original view.
    #[arg(long = "abort", conflicts_with_all = ["continue_rebase", "destination", "insert_after", "insert_before", "revision", "source", "branch", "dry_run"])]
    pub abort: bool,
    /// Allow rebase during an active Git operation (overrides the Git-operation guard),
    /// or remove an unreadable `.ord/rebase-state` directly when used with `--abort`.
    #[arg(short = 'f', long)]
    pub force: bool,
    /// Show what rebase would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`.
    #[arg(long = "no-reuse-resolutions")]
    pub no_reuse_resolutions: bool,
}

//! CLI argument definition for `ord rebase`.

/// Arguments of `ord rebase`.
#[derive(Debug, Default)]
pub struct RebaseArgs {
    /// Rebase only this revision; its descendants are rebased onto its parents.
    pub revision: Option<String>,
    /// Rebase this revision and all of its descendants.
    pub source: Option<String>,
    /// Rebase the whole branch containing this revision relative to the destination.
    pub branch: Option<String>,
    /// Destination revision(s) to rebase onto (may be repeated).
    pub destination: Vec<String>,
    /// Splice moved revision(s) immediately after REV, reparenting REV's children onto the moved tip.
    pub insert_after: Option<String>,
    /// Splice moved revision(s) immediately before REV, reparenting REV onto the moved tip.
    pub insert_before: Option<String>,
    /// Edit a linear stack plan interactively in your configured editor.
    pub interactive: bool,
    /// Base revision for interactive or `--autosquash` rebase (`ord rebase -i <BASE>` / `ord rebase --autosquash <BASE>`).
    pub base: Option<String>,
    /// Automatically reorder and mark `fixup!`/`squash!` commits below their targets.
    pub autosquash: bool,
    /// Disable automatic reordering of `fixup!`/`squash!` commits (overrides `rebase.auto_squash`).
    pub no_autosquash: bool,
    /// Run a shell command after each rebased commit (may be repeated); pauses on failure.
    pub exec: Vec<String>,
    /// Resume a paused interactive or `--exec` rebase after editing or resolving conflicts.
    pub continue_rebase: bool,
    /// Abort a paused interactive or `--exec` rebase and restore the original view.
    pub abort: bool,
    /// Allow rebase during an active Git operation (overrides the Git-operation guard),
    /// or remove an unreadable `.ord/rebase-state` directly when used with `--abort`.
    pub force: bool,
    /// Show what rebase would change without modifying the repository or working copy.
    pub dry_run: bool,
    /// Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`.
    pub no_reuse_resolutions: bool,
}

//! CLI argument definition for `ord save`.

use std::path::PathBuf;

use clap::Args;
use pqvcs_cli_engine::commands::message::MessageArgs;

/// Arguments of `ord save`.
#[derive(Debug, Default, Args)]
pub struct SaveArgs {
    /// Message input (`-m`/`--message`, `-F`/`--file`) and trailers (`--trailer`, `-s`/`--signoff`).
    #[command(flatten)]
    pub message: MessageArgs,
    /// Add these files whatever their size.
    #[arg(long, num_args = 1..)]
    pub include: Vec<PathBuf>,
    /// Save even when nothing changed.
    #[arg(long)]
    pub allow_empty: bool,
    /// Skip pre-save hooks (allowed for human device signers only; refused in `ord agent` runs).
    #[arg(long)]
    pub no_verify: bool,
    /// Amend the previous saved change (`@-`) instead of creating a new one.
    #[arg(long)]
    pub amend: bool,
    /// Create a fixup commit targeting REV (`fixup! <subject>`) for `ord rebase --autosquash`.
    #[arg(long = "fixup", value_name = "REV", conflicts_with_all = ["squash", "amend"])]
    pub fixup: Option<String>,
    /// Create a squash commit targeting REV (`squash! <subject>`) for `ord rebase --autosquash`.
    #[arg(long = "squash", value_name = "REV", conflicts_with_all = ["fixup", "amend"])]
    pub squash: Option<String>,
    /// When amending, skip replaying descendant revisions onto the amended change.
    #[arg(long, requires = "amend")]
    pub no_rebase: bool,
    /// Show the unified diff in the interactive save editor buffer
    /// (populated from the global `-v`/`--verbose` flag on the CLI or set directly in tests).
    #[arg(skip)]
    pub verbose: bool,
    /// Interactively select hunks to save (alias: `-i`/`--interactive`).
    #[arg(
        short = 'p',
        long = "patch",
        short_alias = 'i',
        visible_alias = "interactive"
    )]
    pub patch: bool,
    /// Preview the save without writing to `.ord/`, running hooks, or opening an editor.
    #[arg(long, conflicts_with = "patch")]
    pub dry_run: bool,
    /// Save only changes under these paths (default: all working-copy changes).
    #[arg(value_name = "PATH")]
    pub paths: Vec<PathBuf>,
}

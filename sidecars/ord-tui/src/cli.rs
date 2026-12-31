//! Command-line arguments for the `ord-tui` binary.

use std::path::PathBuf;

use clap::Parser;

/// Opt-in Ratatui terminal UI for Ordinality over the `ordinality.cli.v1` JSON contract.
#[derive(Debug, Clone, PartialEq, Eq, Parser)]
#[command(name = "ord-tui", about, disable_version_flag = true)]
pub struct Args {
    /// Target Ordinality repository directory (defaults to current directory).
    #[arg(short = 'C', long = "repo", default_value = ".")]
    pub repo: PathBuf,
    /// Path to the `ord` binary (defaults to `ORD_BIN` env var or `ord` on PATH).
    #[arg(long = "ord-bin")]
    pub ord_bin: Option<PathBuf>,
    /// Repository lock timeout passed to `ord --lock-timeout`.
    #[arg(long = "lock-timeout", default_value = "5s")]
    pub lock_timeout: String,
    /// Optional `.ocp` proof bundle to inspect in the Proof/Waves tab.
    #[arg(long = "proof")]
    pub proof: Option<PathBuf>,
    /// Path to a TOML configuration file (overrides `ORD_TUI_CONFIG` and XDG default).
    #[arg(long = "config")]
    pub config: Option<PathBuf>,
    /// Disable terminal mouse capture (allows immediate native terminal text selection).
    #[arg(long = "no-mouse")]
    pub no_mouse: bool,
    /// Print version information and exit.
    #[arg(short = 'V', long = "version")]
    pub version: bool,
    /// Emit minified JSON output (supported with `--version`).
    #[arg(long = "json")]
    pub json: bool,
}

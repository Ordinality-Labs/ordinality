//! The colocated Git bridge and its boundaries with the CLI and kernel.

pub mod attributes;
pub mod binary;
pub mod colocate;
pub mod config;
pub mod convert;
pub mod drift;
pub mod export;
pub mod import;
pub mod index;
pub mod mapping;
pub mod objects;
pub mod refs;
pub mod sync;

use crate::CliError;

/// How the colocated Git bridge handles an unavailable Git binary or a
/// `safe.directory` ownership refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeMode {
    /// Ordinary `ord` commands: warn at most once per command and continue
    /// without Git.
    BestEffort,
    /// Explicit `ord git sync`: return an error (exit status 1) without
    /// printing a bridge-off warning.
    Strict,
}

/// Per-command execution mode and warning-deduplication state shared across
/// `resume_export`, `import_before_snapshot`, and `export`.
#[derive(Debug, Clone, Copy)]
pub struct BridgeContext {
    mode: BridgeMode,
    warned_unavailable: bool,
    deferred_operation: Option<&'static str>,
}

impl BridgeContext {
    /// Creates a best-effort bridge context for an ordinary `ord` command.
    pub fn best_effort() -> Self {
        Self {
            mode: BridgeMode::BestEffort,
            warned_unavailable: false,
            deferred_operation: None,
        }
    }

    /// Creates a strict bridge context for `ord git sync`.
    pub fn strict() -> Self {
        Self {
            mode: BridgeMode::Strict,
            warned_unavailable: false,
            deferred_operation: None,
        }
    }

    /// Whether this command fails on unavailable or ownership-refused Git.
    pub fn is_strict(&self) -> bool {
        self.mode == BridgeMode::Strict
    }

    /// Handles a failed [`binary::Git::find`] according to this context's mode.
    ///
    /// In strict mode, returns [`CliError::GitUnavailable`]. In best-effort
    /// mode, prints the bridge-off warning at most once per command and returns
    /// `Ok(())`.
    pub(crate) fn handle_git_unavailable(&mut self, reason: &'static str) -> Result<(), CliError> {
        if self.is_strict() {
            return Err(CliError::GitUnavailable(reason));
        }
        if !self.warned_unavailable {
            self.warned_unavailable = true;
            eprintln!(
                "ord: warning: Git bridge is off for this command ({reason}); install or repair Git 2.34 or newer, then run 'ord git sync'"
            );
        }
        Ok(())
    }

    /// Handles [`CliError::GitOwnershipRefused`] according to this context's
    /// mode.
    ///
    /// In strict mode, returns [`CliError::GitOwnershipRefused`]. In
    /// best-effort mode, prints the bridge-off warning at most once per command
    /// and returns `Ok(())`.
    pub(crate) fn handle_ownership_refused(&mut self, message: String) -> Result<(), CliError> {
        if self.is_strict() {
            return Err(CliError::GitOwnershipRefused(message));
        }
        if !self.warned_unavailable {
            self.warned_unavailable = true;
            let detail = crate::display::escape(message.trim().as_bytes());
            eprintln!(
                "ord: warning: Git bridge is off for this command: Git refused the repository ({detail}); review safe.directory, then run 'ord git sync'"
            );
        }
        Ok(())
    }

    /// Records that a Git operation blocked ref or export updates during this
    /// command.
    pub(crate) fn note_deferred(&mut self, operation: &'static str) {
        self.deferred_operation.get_or_insert(operation);
    }

    /// Returns any Git operation that caused updates to be deferred during this
    /// command.
    pub(crate) fn deferred_operation(&self) -> Option<&'static str> {
        self.deferred_operation
    }
}

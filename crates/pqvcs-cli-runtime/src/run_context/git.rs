//! Explicit Git executable override helpers on [`RunContext`].

use std::path::{Path, PathBuf};

use pqvcs_cli_core::executable::{override_git_executable, GitExecutableGuard};

use super::RunContext;

impl RunContext {
    /// Attaches an explicit Git executable path override, bypassing `ORD_GIT`
    /// and `PATH` lookup for the duration of commands executed with this context.
    pub fn with_git_executable(mut self, exe: impl Into<PathBuf>) -> Self {
        self.git_executable = Some(exe.into());
        self
    }

    /// Explicit Git executable override, if configured.
    pub fn git_executable(&self) -> Option<&Path> {
        self.git_executable.as_deref()
    }

    /// Installs a thread-local Git executable override guard for this context's
    /// [`Self::git_executable`], returning `None` when no override is configured.
    pub fn scope_git_executable(&self) -> Option<GitExecutableGuard> {
        self.git_executable.clone().map(override_git_executable)
    }
}

//! Isolated Git worktree plumbing helpers on [`Git`].

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Stdio};

use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_core::CliError;

use super::{execute, scrub_environment, Git, HOOKS_OVERRIDE};

impl Git {
    /// Resolves `HEAD` to its full commit hex string using this repository's
    /// configured Git binary with [`super::REMOVED_ENVIRONMENT`] scrubbed and
    /// [`HOOKS_OVERRIDE`] active.
    pub fn rev_parse_head(&self) -> Result<String, CliError> {
        let stdout = self.run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("HEAD"),
            ],
            b"",
        )?;
        Ok(String::from_utf8_lossy(&stdout).trim().to_owned())
    }

    /// Creates a detached linked Git worktree at `ws_root` checked out to
    /// `commit_hex`, using this repository's configured Git binary with
    /// [`super::REMOVED_ENVIRONMENT`] scrubbed and [`HOOKS_OVERRIDE`] active.
    pub fn worktree_add(&self, ws_root: &Path, commit_hex: &str) -> Result<(), CliError> {
        self.worktree_add_inner(ws_root, commit_hex, false)
    }

    /// Creates a detached linked Git worktree at `ws_root` pointing at
    /// `commit_hex` with `--no-checkout` (leaving the working tree empty for
    /// Ord checkout materialization), using [`super::REMOVED_ENVIRONMENT`]
    /// scrubbing and [`HOOKS_OVERRIDE`].
    pub fn worktree_add_no_checkout(
        &self,
        ws_root: &Path,
        commit_hex: &str,
    ) -> Result<(), CliError> {
        self.worktree_add_inner(ws_root, commit_hex, true)
    }

    fn worktree_add_inner(
        &self,
        ws_root: &Path,
        commit_hex: &str,
        no_checkout: bool,
    ) -> Result<(), CliError> {
        let work_tree = strip_windows_verbatim_prefix(&self.work_tree);
        let ws_root = strip_windows_verbatim_prefix(ws_root);
        let mut command = Command::new(&self.exe);
        command
            .arg("-C")
            .arg(work_tree.as_ref())
            .args(["-c", HOOKS_OVERRIDE])
            .args(["worktree", "add", "--detach"]);
        if no_checkout {
            command.arg("--no-checkout");
        }
        command
            .arg(ws_root.as_ref())
            .arg(commit_hex)
            .current_dir(work_tree.as_ref())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        execute(command, "worktree", b"").map(|_| ())
    }

    /// Populates this worktree's Git index from `HEAD` without touching
    /// working tree files, using [`super::REMOVED_ENVIRONMENT`] scrubbing and
    /// [`HOOKS_OVERRIDE`].
    pub fn read_tree_head(&self) -> Result<(), CliError> {
        self.run(&[OsStr::new("read-tree"), OsStr::new("HEAD")], b"")
            .map(|_| ())
    }

    /// Force-removes a linked Git worktree at `ws_root`, using this
    /// repository's configured Git binary with [`super::REMOVED_ENVIRONMENT`]
    /// scrubbed and [`HOOKS_OVERRIDE`] active.
    pub fn worktree_remove(&self, ws_root: &Path) -> Result<(), CliError> {
        let work_tree = strip_windows_verbatim_prefix(&self.work_tree);
        let ws_root = strip_windows_verbatim_prefix(ws_root);
        let mut command = Command::new(&self.exe);
        command
            .arg("-C")
            .arg(work_tree.as_ref())
            .args(["-c", HOOKS_OVERRIDE])
            .args(["worktree", "remove", "--force"])
            .arg(ws_root.as_ref())
            .current_dir(work_tree.as_ref())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        execute(command, "worktree", b"").map(|_| ())
    }
}

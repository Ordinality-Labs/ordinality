//! Extended [`OrdClient`] wrappers for `ord git`, `merge`, `split`, `revert`, `clean`,
//! `stash`, and `op` commands using `ordinality.cli.v1` `--json` output.

use std::sync::Arc;

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::model_ext::{
    CleanData, GitColocateData, MergeData, RevertData, SplitData, StashApplyData, StashDropData,
    StashListData, StashPushData,
};

/// Options for `ord split --json`.
#[derive(Debug, Clone, Default)]
pub struct SplitOptions {
    pub revision: Option<String>,
    pub message: Option<String>,
    pub paths: Vec<String>,
    pub dry_run: bool,
}

impl OrdClient {
    /// Runs `ord git colocate --json` with cancellation support.
    pub fn git_colocate_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitColocateData, ClientError> {
        self.call_json_cancellable(&["git", "colocate"], handle)
    }

    /// Runs `ord git colocate --json`.
    pub fn git_colocate(&self) -> Result<GitColocateData, ClientError> {
        self.call_json(&["git", "colocate"])
    }

    /// Runs `ord merge <revsets...> [-m <msg>] [--dry-run] --json`.
    pub fn merge(
        &self,
        revsets: &[String],
        message: Option<&str>,
        dry_run: bool,
    ) -> Result<MergeData, ClientError> {
        let mut args: Vec<&str> = vec!["merge"];
        if let Some(m) = message.filter(|s| !s.is_empty()) {
            args.push("-m");
            args.push(m);
        }
        if dry_run {
            args.push("--dry-run");
        }
        for rev in revsets {
            args.push(rev.as_str());
        }
        self.call_json(&args)
    }

    /// Runs `ord split [-r <rev>] [-m <msg>] [--dry-run] -- <paths...> --json`.
    pub fn split(&self, options: &SplitOptions) -> Result<SplitData, ClientError> {
        let mut args: Vec<&str> = vec!["split"];
        if let Some(rev) = options.revision.as_deref().filter(|s| !s.is_empty()) {
            args.push("-r");
            args.push(rev);
        }
        if let Some(msg) = options.message.as_deref().filter(|s| !s.is_empty()) {
            args.push("-m");
            args.push(msg);
        }
        if options.dry_run {
            args.push("--dry-run");
        }
        if !options.paths.is_empty() {
            args.push("--");
            for p in &options.paths {
                args.push(p.as_str());
            }
        }
        self.call_json(&args)
    }

    /// Runs `ord revert [--dry-run] <revsets...> --json`.
    pub fn revert(&self, revsets: &[String], dry_run: bool) -> Result<RevertData, ClientError> {
        let mut args: Vec<&str> = vec!["revert"];
        if dry_run {
            args.push("--dry-run");
        }
        for rev in revsets {
            args.push(rev.as_str());
        }
        self.call_json(&args)
    }

    /// Runs `ord clean [--dry-run | --force] [--ignored] --json`.
    pub fn clean(&self, dry_run: bool, ignored: bool) -> Result<CleanData, ClientError> {
        let mut args = if dry_run {
            vec!["clean", "--dry-run"]
        } else {
            vec!["clean", "--force"]
        };
        if ignored {
            args.push("--ignored");
        }
        self.call_json(&args)
    }

    /// Runs `ord stash list --json`.
    pub fn stash_list(&self) -> Result<StashListData, ClientError> {
        self.call_json(&["stash", "list"])
    }

    /// Runs `ord stash push [-m <msg>] [--dry-run] --json`.
    pub fn stash_push(
        &self,
        message: Option<&str>,
        dry_run: bool,
    ) -> Result<StashPushData, ClientError> {
        let mut args = vec!["stash", "push"];
        if let Some(m) = message.filter(|s| !s.is_empty()) {
            args.push("-m");
            args.push(m);
        }
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json(&args)
    }

    /// Runs `ord stash pop [<target>] [--dry-run] --json`.
    pub fn stash_pop(
        &self,
        target: Option<&str>,
        dry_run: bool,
    ) -> Result<StashApplyData, ClientError> {
        let mut args = vec!["stash", "pop"];
        if dry_run {
            args.push("--dry-run");
        }
        if let Some(t) = target.filter(|s| !s.is_empty()) {
            args.push(t);
        }
        self.call_json(&args)
    }

    /// Runs `ord stash apply [<target>] [--dry-run] --json`.
    pub fn stash_apply(
        &self,
        target: Option<&str>,
        dry_run: bool,
    ) -> Result<StashApplyData, ClientError> {
        let mut args = vec!["stash", "apply"];
        if dry_run {
            args.push("--dry-run");
        }
        if let Some(t) = target.filter(|s| !s.is_empty()) {
            args.push(t);
        }
        self.call_json(&args)
    }

    /// Runs `ord stash drop [<target>] [--dry-run] --json`.
    pub fn stash_drop(
        &self,
        target: Option<&str>,
        dry_run: bool,
    ) -> Result<StashDropData, ClientError> {
        let mut args = vec!["stash", "drop"];
        if dry_run {
            args.push("--dry-run");
        }
        if let Some(t) = target.filter(|s| !s.is_empty()) {
            args.push(t);
        }
        self.call_json(&args)
    }
}

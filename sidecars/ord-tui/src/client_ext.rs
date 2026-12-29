//! Extended [`OrdClient`] wrappers for `ord git`, `merge`, `split`, `revert`, `clean`,
//! `stash`, and `op` commands using `ordinality.cli.v1` `--json` output.

use std::sync::Arc;

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::model_ext::{
    CleanData, GitColocateData, GitFetchData, GitPullData, GitPushData, GitSyncData, MergeData,
    OpLogData, OpRestoreData, OpShowData, RevertData, SplitData, StashApplyData, StashDropData,
    StashListData, StashPushData,
};

/// Options for `ord git pull --json`.
#[derive(Debug, Clone, Default)]
pub struct GitPullOptions {
    pub remote: Option<String>,
    pub branch: Option<String>,
    pub dry_run: bool,
}

/// Options for `ord git push --json`.
#[derive(Debug, Clone, Default)]
pub struct GitPushOptions {
    pub remote: Option<String>,
    pub refspecs: Vec<String>,
    pub force_with_lease: bool,
    pub set_upstream: bool,
    pub dry_run: bool,
}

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

    /// Runs `ord git sync --json` with cancellation support.
    pub fn git_sync_ext_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitSyncData, ClientError> {
        self.call_json_cancellable(&["git", "sync"], handle)
    }

    /// Runs `ord git sync --json`.
    pub fn git_sync(&self) -> Result<GitSyncData, ClientError> {
        self.call_json(&["git", "sync"])
    }

    /// Runs `ord git fetch [remote] [--prune] --json` with cancellation support.
    pub fn git_fetch_ext_cancellable(
        &self,
        remote: Option<&str>,
        prune: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitFetchData, ClientError> {
        let mut args = vec!["git", "fetch"];
        if prune {
            args.push("--prune");
        }
        if let Some(r) = remote.filter(|s| !s.is_empty()) {
            args.push(r);
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord git fetch [remote] [--prune] --json`.
    pub fn git_fetch(
        &self,
        remote: Option<&str>,
        prune: bool,
    ) -> Result<GitFetchData, ClientError> {
        let mut args = vec!["git", "fetch"];
        if prune {
            args.push("--prune");
        }
        if let Some(r) = remote.filter(|s| !s.is_empty()) {
            args.push(r);
        }
        self.call_json(&args)
    }

    /// Runs `ord git pull [--dry-run] [remote] [branch] --json` with cancellation support.
    pub fn git_pull_cancellable(
        &self,
        options: &GitPullOptions,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitPullData, ClientError> {
        let args = build_git_pull_args(options);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord git pull [--dry-run] [remote] [branch] --json`.
    pub fn git_pull(&self, options: &GitPullOptions) -> Result<GitPullData, ClientError> {
        let args = build_git_pull_args(options);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }

    /// Runs `ord git push [--dry-run] [--force-with-lease] [remote] [refspecs...] --json` with cancellation support.
    pub fn git_push_opts_cancellable(
        &self,
        options: &GitPushOptions,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitPushData, ClientError> {
        let args = build_git_push_args(options);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord git push [--dry-run] [--force-with-lease] [remote] [refspecs...] --json`.
    pub fn git_push(&self, options: &GitPushOptions) -> Result<GitPushData, ClientError> {
        let args = build_git_push_args(options);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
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

    /// Runs `ord op log -n <limit> --json` with cancellation support.
    pub fn op_log_cancellable(
        &self,
        limit: usize,
        handle: &Arc<ProcessHandle>,
    ) -> Result<OpLogData, ClientError> {
        let limit_str = limit.to_string();
        self.call_json_cancellable(&["op", "log", "-n", &limit_str], handle)
    }

    /// Runs `ord op log -n <limit> --json`.
    pub fn op_log(&self, limit: usize) -> Result<OpLogData, ClientError> {
        let limit_str = limit.to_string();
        self.call_json(&["op", "log", "-n", &limit_str])
    }

    /// Runs `ord op show <op_id> --stat --json` with cancellation support.
    pub fn op_show_cancellable(
        &self,
        op_id: &str,
        handle: &Arc<ProcessHandle>,
    ) -> Result<OpShowData, ClientError> {
        self.call_json_cancellable(&["op", "show", op_id, "--stat"], handle)
    }

    /// Runs `ord op show <op_id> --stat --json`.
    pub fn op_show(&self, op_id: &str) -> Result<OpShowData, ClientError> {
        self.call_json(&["op", "show", op_id, "--stat"])
    }

    /// Runs `ord op restore <op_id> [--dry-run] --json`.
    pub fn op_restore(&self, op_id: &str, dry_run: bool) -> Result<OpRestoreData, ClientError> {
        let mut args = vec!["op", "restore", op_id];
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json(&args)
    }
}

fn build_git_pull_args(options: &GitPullOptions) -> Vec<String> {
    let mut args = vec!["git".to_owned(), "pull".to_owned()];
    if options.dry_run {
        args.push("--dry-run".to_owned());
    }
    if let Some(remote) = options.remote.as_deref().filter(|s| !s.is_empty()) {
        args.push(remote.to_owned());
        if let Some(branch) = options.branch.as_deref().filter(|s| !s.is_empty()) {
            args.push(branch.to_owned());
        }
    }
    args
}

fn build_git_push_args(options: &GitPushOptions) -> Vec<String> {
    let mut args = vec!["git".to_owned(), "push".to_owned()];
    if options.dry_run {
        args.push("--dry-run".to_owned());
    }
    if options.force_with_lease {
        args.push("--force-with-lease".to_owned());
    }
    if options.set_upstream {
        args.push("--set-upstream".to_owned());
    }
    if let Some(remote) = options.remote.as_deref().filter(|s| !s.is_empty()) {
        args.push(remote.to_owned());
    }
    for refspec in &options.refspecs {
        args.push(refspec.clone());
    }
    args
}

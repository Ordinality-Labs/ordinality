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

    /// Runs `ord merge <revsets...> [-m <msg>] [--dry-run] --json` with cancellation support.
    pub fn merge_cancellable(
        &self,
        revsets: &[String],
        message: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<MergeData, ClientError> {
        let args = build_merge_args(revsets, message, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }
    /// Runs `ord merge <revsets...> [-m <msg>] [--dry-run] --json`.
    pub fn merge(
        &self,
        revsets: &[String],
        message: Option<&str>,
        dry_run: bool,
    ) -> Result<MergeData, ClientError> {
        let args = build_merge_args(revsets, message, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }

    /// Runs `ord split [-r <rev>] [-m <msg>] [--dry-run] -- <paths...> --json` with cancellation support.
    pub fn split_cancellable(
        &self,
        options: &SplitOptions,
        handle: &Arc<ProcessHandle>,
    ) -> Result<SplitData, ClientError> {
        let args = build_split_args(options);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord split [-r <rev>] [-m <msg>] [--dry-run] -- <paths...> --json`.
    pub fn split(&self, options: &SplitOptions) -> Result<SplitData, ClientError> {
        let args = build_split_args(options);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }

    /// Runs `ord revert [--dry-run] <revsets...> --json` with cancellation support.
    pub fn revert_cancellable(
        &self,
        revsets: &[String],
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<RevertData, ClientError> {
        let args = build_revert_args(revsets, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord revert [--dry-run] <revsets...> --json`.
    pub fn revert(&self, revsets: &[String], dry_run: bool) -> Result<RevertData, ClientError> {
        let args = build_revert_args(revsets, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }

    /// Runs `ord clean [--dry-run | --force] [--ignored] --json` with cancellation support.
    pub fn clean_cancellable(
        &self,
        dry_run: bool,
        ignored: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<CleanData, ClientError> {
        let args = build_clean_args(dry_run, ignored);
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord clean [--dry-run | --force] [--ignored] --json`.
    pub fn clean(&self, dry_run: bool, ignored: bool) -> Result<CleanData, ClientError> {
        let args = build_clean_args(dry_run, ignored);
        self.call_json(&args)
    }

    /// Runs `ord stash list --json` with cancellation support.
    pub fn stash_list_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<StashListData, ClientError> {
        self.call_json_cancellable(&["stash", "list"], handle)
    }

    /// Runs `ord stash list --json`.
    pub fn stash_list(&self) -> Result<StashListData, ClientError> {
        self.call_json(&["stash", "list"])
    }

    /// Runs `ord stash push [-m <msg>] [--dry-run] --json` with cancellation support.
    pub fn stash_push_cancellable(
        &self,
        message: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<StashPushData, ClientError> {
        let args = build_stash_push_args(message, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord stash push [-m <msg>] [--dry-run] --json`.
    pub fn stash_push(
        &self,
        message: Option<&str>,
        dry_run: bool,
    ) -> Result<StashPushData, ClientError> {
        let args = build_stash_push_args(message, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }

    /// Runs `ord stash pop [<target>] [--dry-run] --json` with cancellation support.
    pub fn stash_pop_cancellable(
        &self,
        target: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<StashApplyData, ClientError> {
        let args = build_stash_target_args("pop", target, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord stash pop [<target>] [--dry-run] --json`.
    pub fn stash_pop(
        &self,
        target: Option<&str>,
        dry_run: bool,
    ) -> Result<StashApplyData, ClientError> {
        let args = build_stash_target_args("pop", target, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }

    /// Runs `ord stash apply [<target>] [--dry-run] --json` with cancellation support.
    pub fn stash_apply_cancellable(
        &self,
        target: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<StashApplyData, ClientError> {
        let args = build_stash_target_args("apply", target, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord stash apply [<target>] [--dry-run] --json`.
    pub fn stash_apply(
        &self,
        target: Option<&str>,
        dry_run: bool,
    ) -> Result<StashApplyData, ClientError> {
        let args = build_stash_target_args("apply", target, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }

    /// Runs `ord stash drop [<target>] [--dry-run] --json` with cancellation support.
    pub fn stash_drop_cancellable(
        &self,
        target: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<StashDropData, ClientError> {
        let args = build_stash_target_args("drop", target, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json_cancellable(&refs, handle)
    }

    /// Runs `ord stash drop [<target>] [--dry-run] --json`.
    pub fn stash_drop(
        &self,
        target: Option<&str>,
        dry_run: bool,
    ) -> Result<StashDropData, ClientError> {
        let args = build_stash_target_args("drop", target, dry_run);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        self.call_json(&refs)
    }
}
fn build_merge_args(revsets: &[String], message: Option<&str>, dry_run: bool) -> Vec<String> {
    let mut args = vec!["merge".to_owned()];
    if let Some(m) = message.filter(|s| !s.is_empty()) {
        args.push("-m".to_owned());
        args.push(m.to_owned());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    for rev in revsets {
        args.push(rev.clone());
    }
    args
}

fn build_split_args(options: &SplitOptions) -> Vec<String> {
    let mut args = vec!["split".to_owned()];
    if let Some(rev) = options.revision.as_deref().filter(|s| !s.is_empty()) {
        args.push("-r".to_owned());
        args.push(rev.to_owned());
    }
    if let Some(msg) = options.message.as_deref().filter(|s| !s.is_empty()) {
        args.push("-m".to_owned());
        args.push(msg.to_owned());
    }
    if options.dry_run {
        args.push("--dry-run".to_owned());
    }
    if !options.paths.is_empty() {
        args.push("--".to_owned());
        for p in &options.paths {
            args.push(p.clone());
        }
    }
    args
}

fn build_revert_args(revsets: &[String], dry_run: bool) -> Vec<String> {
    let mut args = vec!["revert".to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    for rev in revsets {
        args.push(rev.clone());
    }
    args
}

fn build_clean_args(dry_run: bool, ignored: bool) -> Vec<&'static str> {
    let mut args = if dry_run {
        vec!["clean", "--dry-run"]
    } else {
        vec!["clean", "--force"]
    };
    if ignored {
        args.push("--ignored");
    }
    args.push("--too-large");
    args
}

fn build_stash_push_args(message: Option<&str>, dry_run: bool) -> Vec<String> {
    let mut args = vec!["stash".to_owned(), "push".to_owned()];
    if let Some(m) = message.filter(|s| !s.is_empty()) {
        args.push("-m".to_owned());
        args.push(m.to_owned());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

fn build_stash_target_args(subcmd: &str, target: Option<&str>, dry_run: bool) -> Vec<String> {
    let mut args = vec!["stash".to_owned(), subcmd.to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    if let Some(t) = target.filter(|s| !s.is_empty()) {
        args.push(t.to_owned());
    }
    args
}

//! Cancellable `ord --json` client methods for remote sync (`git fetch`, `pull`,
//! `git push`, `git sync`) and pull request (`ord pr`) subcommands.

use std::sync::Arc;

use crate::client::{ClientError, OrdClient, ProcessHandle};
use crate::model_remote::{
    GitFetchData, GitPushData, GitSyncData, PrCheckoutData, PrChecksData, PrCommentsData,
    PrCreateData, PrDiffData, PrListData, PrMergeData, PrReadinessData, PrReadyData, PrReplyData,
    PrResolveThreadData, PrReviewData, PrStackStatusData, PrStatusData, PrSyncData, PrViewData,
    PullData,
};

impl OrdClient {
    /// Runs `ord git fetch [--prune] --json` bound to `handle`.
    pub(crate) fn git_fetch_cancellable(
        &self,
        prune: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitFetchData, ClientError> {
        let mut args = vec!["git", "fetch"];
        if prune {
            args.push("--prune");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pull [--stack] [--dry-run] --json` bound to `handle`.
    pub(crate) fn pull_cancellable(
        &self,
        stack: bool,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PullData, ClientError> {
        let mut args = vec!["pull"];
        if stack {
            args.push("--stack");
        }
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord git push [--dry-run] [--force-with-lease] --json` bound to `handle`.
    pub(crate) fn git_push_cancellable(
        &self,
        dry_run: bool,
        force_with_lease: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitPushData, ClientError> {
        let mut args = vec!["git", "push"];
        if dry_run {
            args.push("--dry-run");
        }
        if force_with_lease {
            args.push("--force-with-lease");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord git sync --json` bound to `handle`.
    pub(crate) fn git_sync_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<GitSyncData, ClientError> {
        self.call_json_cancellable(&["git", "sync"], handle)
    }

    /// Runs `ord pr status --json` bound to `handle`.
    pub(crate) fn pr_status_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrStatusData, ClientError> {
        self.call_json_cancellable(&["pr", "status"], handle)
    }

    /// Runs `ord pr status --stack --json` bound to `handle`.
    pub(crate) fn pr_stack_status_cancellable(
        &self,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrStackStatusData, ClientError> {
        self.call_json_cancellable(&["pr", "status", "--stack"], handle)
    }

    /// Runs `ord pr list --state <state> --limit <limit> --json` bound to `handle`.
    pub(crate) fn pr_list_cancellable(
        &self,
        state: &str,
        limit: usize,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrListData, ClientError> {
        let limit_str = limit.to_string();
        self.call_json_cancellable(
            &["pr", "list", "--state", state, "--limit", &limit_str],
            handle,
        )
    }

    /// Runs `ord pr view <number> --no-diff --json` bound to `handle`.
    pub(crate) fn pr_view_cancellable(
        &self,
        number: u64,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrViewData, ClientError> {
        let num = number.to_string();
        self.call_json_cancellable(&["pr", "view", &num, "--no-diff"], handle)
    }

    /// Runs `ord pr checks <number> --json` bound to `handle`.
    pub(crate) fn pr_checks_cancellable(
        &self,
        number: u64,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrChecksData, ClientError> {
        let num = number.to_string();
        self.call_json_cancellable(&["pr", "checks", &num], handle)
    }

    /// Runs `ord pr comments <number> --json` bound to `handle`.
    pub(crate) fn pr_comments_cancellable(
        &self,
        number: u64,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrCommentsData, ClientError> {
        let num = number.to_string();
        self.call_json_cancellable(&["pr", "comments", &num], handle)
    }

    /// Runs local offline `ord pr check --json` bound to `handle`.
    pub(crate) fn pr_check_cancellable(
        &self,
        stack: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrReadinessData, ClientError> {
        let mut args = vec!["pr", "check"];
        if stack {
            args.push("--stack");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr create [--title <t>] [--stack] [--draft] [--push] [--dry-run] --json`.
    pub(crate) fn pr_create_cancellable(
        &self,
        title: Option<&str>,
        stack: bool,
        draft: bool,
        push: bool,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrCreateData, ClientError> {
        let mut args: Vec<&str> = vec!["pr", "create"];
        if let Some(t) = title.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--title");
            args.push(t);
        }
        if stack {
            args.push("--stack");
        }
        if draft {
            args.push("--draft");
        }
        if push {
            args.push("--push");
        }
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr sync [--dry-run] --json` bound to `handle`.
    pub(crate) fn pr_sync_cancellable(
        &self,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrSyncData, ClientError> {
        let mut args = vec!["pr", "sync"];
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr checkout <number> [--dry-run] --json` bound to `handle`.
    pub(crate) fn pr_checkout_cancellable(
        &self,
        number: u64,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrCheckoutData, ClientError> {
        let num = number.to_string();
        let mut args = vec!["pr", "checkout", &num];
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr ready <number> [--undo] [--dry-run] --json` bound to `handle`.
    pub(crate) fn pr_ready_cancellable(
        &self,
        number: u64,
        undo: bool,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrReadyData, ClientError> {
        let num = number.to_string();
        let mut args = vec!["pr", "ready", &num];
        if undo {
            args.push("--undo");
        }
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr diff <number> --json` bound to `handle`.
    pub(crate) fn pr_diff_cancellable(
        &self,
        number: u64,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrDiffData, ClientError> {
        let num = number.to_string();
        self.call_json_cancellable(&["pr", "diff", &num], handle)
    }

    /// Runs `ord pr review <number> --approve|--request-changes|--comment [--body <text>] [--dry-run] --json`.
    pub(crate) fn pr_review_cancellable(
        &self,
        number: u64,
        action: &str,
        body: Option<&str>,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrReviewData, ClientError> {
        let num = number.to_string();
        let mut args = vec!["pr", "review", &num];
        match action {
            "approve" => args.push("--approve"),
            "request-changes" => args.push("--request-changes"),
            _ => args.push("--comment"),
        }
        if let Some(text) = body.map(str::trim).filter(|s| !s.is_empty()) {
            args.push("--body");
            args.push(text);
        }
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr reply <number> --thread <id> --body <text> [--dry-run] --json`.
    pub(crate) fn pr_reply_cancellable(
        &self,
        number: u64,
        thread_id: &str,
        body: &str,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrReplyData, ClientError> {
        let num = number.to_string();
        let mut args = vec!["pr", "reply", &num, "--thread", thread_id, "--body", body];
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr resolve-thread <number> --thread <id> [--undo] [--dry-run] --json`.
    pub(crate) fn pr_resolve_thread_cancellable(
        &self,
        number: u64,
        thread_id: &str,
        undo: bool,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrResolveThreadData, ClientError> {
        let num = number.to_string();
        let mut args = vec!["pr", "resolve-thread", &num, "--thread", thread_id];
        if undo {
            args.push("--undo");
        }
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }

    /// Runs `ord pr merge <number> --merge|--squash|--rebase [--delete-branch] [--auto] [--queue] [--dry-run] --json`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn pr_merge_cancellable(
        &self,
        number: u64,
        method: &str,
        delete_branch: bool,
        auto: bool,
        queue: bool,
        dry_run: bool,
        handle: &Arc<ProcessHandle>,
    ) -> Result<PrMergeData, ClientError> {
        let num = number.to_string();
        let mut args = vec!["pr", "merge", &num];
        match method {
            "squash" => args.push("--squash"),
            "rebase" => args.push("--rebase"),
            _ => args.push("--merge"),
        }
        if delete_branch {
            args.push("--delete-branch");
        }
        if auto {
            args.push("--auto");
        }
        if queue {
            args.push("--queue");
        }
        if dry_run {
            args.push("--dry-run");
        }
        self.call_json_cancellable(&args, handle)
    }
}

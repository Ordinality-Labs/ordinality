//! Manual `clap` argument parsing implementations for `ord pr merge`.

use super::super::{ForgeOverrideArgs, PrMergeArgs};

impl clap::Args for PrMergeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("number").value_name("NUMBER").conflicts_with("stack").help("Pull request or merge request number (inferred from current branch when omitted; conflicts with `--stack`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stack")
                .long("stack")
                .conflicts_with("number")
                .help("Merge ready pull/merge requests in the local branch stack bottom-to-top"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("upto").long("upto").value_name("BRANCH|NUMBER").requires("stack").alias("up-to").help("Stop merging the stack after this branch name or PR/MR number (requires `--stack`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("base").long("base").value_name("BRANCH").requires("stack").help("Override the trunk / base branch for `--stack` (defaults to remote trunk or `main`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("skip_checks").long("skip-checks").requires("stack").help("Skip CI check / pipeline preflight validation during `--stack` merge (requires `--stack`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("skip_reviews").long("skip-reviews").requires("stack").help("Skip review approval preflight validation during `--stack` merge (requires `--stack`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("merge")
                .long("merge")
                .conflicts_with_all(["squash", "rebase"])
                .help("Create a merge commit (default)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("squash")
                .long("squash")
                .conflicts_with_all(["merge", "rebase"])
                .help("Squash commits when merging"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("rebase")
                .long("rebase")
                .conflicts_with_all(["merge", "squash"])
                .help("Rebase commits when merging"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("delete_branch")
                .long("delete-branch")
                .help("Delete the source/head branch after merging"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("auto")
                .long("auto")
                .help("Enable auto-merge once checks pass"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("queue")
                .long("queue")
                .help("Enqueue the request in the forge merge queue / merge train"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_wait")
                .long("no-wait")
                .requires("stack")
                .help("Submit only the bottom-most trunk-targeted PR when using `--queue` or `--auto`, without waiting or retargeting children (requires `--stack`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("poll_interval")
                .long("poll-interval")
                .value_name("SECS")
                .default_value("10")
                .requires("stack")
                .help("Polling interval in seconds while waiting for merge completion or CI checks during `--stack` merge (default 10)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::u64_arg("timeout")
                .long("timeout")
                .value_name("SECS")
                .default_value("1800")
                .requires("stack")
                .help("Maximum wait time in seconds per layer while waiting for merge completion or CI checks during `--stack` merge (default 1800)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Print the planned forge command without contacting the network"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrMergeArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            number: pqvcs_cli_runtime::cli_args::take_opt(matches, "number")?,
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            upto: pqvcs_cli_runtime::cli_args::take_opt(matches, "upto")?,
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            skip_checks: pqvcs_cli_runtime::cli_args::take_flag(matches, "skip_checks"),
            skip_reviews: pqvcs_cli_runtime::cli_args::take_flag(matches, "skip_reviews"),
            merge: pqvcs_cli_runtime::cli_args::take_flag(matches, "merge"),
            squash: pqvcs_cli_runtime::cli_args::take_flag(matches, "squash"),
            rebase: pqvcs_cli_runtime::cli_args::take_flag(matches, "rebase"),
            delete_branch: pqvcs_cli_runtime::cli_args::take_flag(matches, "delete_branch"),
            auto: pqvcs_cli_runtime::cli_args::take_flag(matches, "auto"),
            queue: pqvcs_cli_runtime::cli_args::take_flag(matches, "queue"),
            no_wait: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_wait"),
            poll_interval: pqvcs_cli_runtime::cli_args::take_req(matches, "poll_interval")?,
            timeout: pqvcs_cli_runtime::cli_args::take_req(matches, "timeout")?,
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

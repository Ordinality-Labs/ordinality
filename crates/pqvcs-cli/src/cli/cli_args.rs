//! Manual `clap` trait implementations for `cli`.

use super::{
    parse_lock_timeout, AbandonArgs, AbsorbArgs, AgentArgs, ApplyArgs, ArchiveArgs, BisectCommand,
    BranchArgs, BugreportArgs, BundleCommand, CherryPickArgs, CleanArgs, Cli, CloneArgs,
    ColorChoice, Command, CompletionsArgs, ConfigCommand, ContextArgs, DescribeArgs, DiffArgs,
    DoctorArgs, DuplicateArgs, EditArgs, EvologArgs, FetchArgs, FileAnnotateArgs, FileCommand,
    FixArgs, GcArgs, GitCommand, GlobalArgs, HostedCommand, InitArgs, KeyCommand, LogArgs,
    MergeArgs, OpCommand, PrCommand, ProofCommand, ProvenanceArgs, PullArgs, PushArgs,
    RangeDiffArgs, RebaseArgs, RedoArgs, RehearseCommand, ResolveArgs, RestoreArgs, RevertArgs,
    SaveArgs, ShelveCommand, ShowArgs, SparseCommand, SplitArgs, SquashArgs, StashArgs, StatusArgs,
    StepArgs, SwitchArgs, TagCommand, TimeChoice, UndoArgs, VerifyArgs, VersionArgs, WhoArgs,
    WorkspaceCommand, CLI_ABOUT, CLI_AFTER_HELP, CLI_LONG_ABOUT, HOSTED_ABOUT, HOSTED_LONG_ABOUT,
};
use clap::ArgAction;

impl clap::Args for GlobalArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::paths("change_dir").short('C').action(ArgAction::Append).value_name("PATH").conflicts_with("repository").help_heading("Global Options").global(true).help("Run as if ord was started in <PATH> instead of the current directory. May be repeated; each path is resolved relative to the previous one"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("repository").short('R').long("repository").value_name("PATH").conflicts_with("change_dir").help_heading("Global Options").global(true).help("Path to the repository to operate on without changing external path resolution"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::value_enum::<ColorChoice>("color")
                .long("color")
                .value_name("WHEN")
                .help_heading("Global Options")
                .global(true)
                .help("When to emit ANSI color in human-readable output"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_pager")
                .long("no-pager")
                .help_heading("Global Options")
                .global(true)
                .help("Write output directly to standard output without spawning a pager"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::value_enum::<TimeChoice>("time").long("time").value_name("FORMAT").help_heading("Global Options").global(true).help("Timestamp format for human-readable output (defaults to relative on interactive terminals)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("json")
                .long("json")
                .help_heading("Global Options")
                .global(true)
                .help(
                    "Write one minified JSON envelope (`ordinality.cli.v1`) instead of human prose",
                ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("non_interactive").long("non-interactive").help_heading("Global Options").global(true).help("Disable interactive prompts and editor launches; fail fast or use non-interactive defaults"));
        cmd = cmd.arg(clap::Arg::new("lock_timeout").value_parser(clap::builder::ValueParser::new(parse_lock_timeout)).long("lock-timeout").value_name("DURATION").global(true).help("Maximum time to wait for the repository lock (e.g. 500ms, 10s, 2m, or milliseconds)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("quiet")
                .short('q')
                .long("quiet")
                .conflicts_with("verbose")
                .help_heading("Global Options")
                .global(true)
                .help("Suppress human-readable output on success and non-error warnings"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("verbose")
                .short('v')
                .long("verbose")
                .conflicts_with("quiet")
                .help_heading("Global Options")
                .global(true)
                .help("Emit additional diagnostic context on standard error"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for GlobalArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            change_dir: pqvcs_cli_runtime::cli_args::take_vec(matches, "change_dir")?,
            repository: pqvcs_cli_runtime::cli_args::take_opt(matches, "repository")?,
            color: pqvcs_cli_runtime::cli_args::take_opt(matches, "color")?,
            no_pager: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_pager"),
            time: pqvcs_cli_runtime::cli_args::take_opt(matches, "time")?,
            json: pqvcs_cli_runtime::cli_args::take_flag(matches, "json"),
            non_interactive: pqvcs_cli_runtime::cli_args::take_flag(matches, "non_interactive"),
            lock_timeout: pqvcs_cli_runtime::cli_args::take_opt(matches, "lock_timeout")?,
            quiet: pqvcs_cli_runtime::cli_args::take_flag(matches, "quiet"),
            verbose: pqvcs_cli_runtime::cli_args::take_flag(matches, "verbose"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::CommandFactory for Cli {
    fn command() -> clap::Command {
        <Self as clap::Args>::augment_args(
            clap::Command::new("ord")
                .about(CLI_ABOUT)
                .long_about(CLI_LONG_ABOUT)
                .version(crate::commands::version::CLAP_VERSION)
                .after_help(CLI_AFTER_HELP)
                .arg_required_else_help(true),
        )
    }

    fn command_for_update() -> clap::Command {
        Self::command()
    }
}

impl clap::Parser for Cli {}

impl clap::Args for Cli {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = <GlobalArgs as clap::Args>::augment_args(cmd);
        cmd = <Command as clap::Subcommand>::augment_subcommands(cmd).subcommand_required(true);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for Cli {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            global: <GlobalArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            command: <Command as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Subcommand for Command {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<InitArgs as clap::Args>::augment_args(
            clap::Command::new("init")
                .about("Create a repository in the current or target directory"),
        ));
        cmd = cmd.subcommand(<CloneArgs as clap::Args>::augment_args(
            clap::Command::new("clone")
                .about("Clone a Git repository and initialize Ordinality colocation in one step"),
        ));
        cmd = cmd.subcommand(<FetchArgs as clap::Args>::augment_args(
            clap::Command::new("fetch").about(
                "Fetch from a Git remote and immediately sync remote-tracking refs into Ordinality",
            ),
        ));
        cmd = cmd.subcommand(<PullArgs as clap::Args>::augment_args(clap::Command::new("pull").about("Fetch from a Git remote and integrate upstream commits into the active branch (`--ff-only` by default; pass `--rebase` or `--merge` when diverged)")));
        cmd = cmd.subcommand(<PushArgs as clap::Args>::augment_args(
            clap::Command::new("push").about(
                "Export local changes, push to a Git remote, and sync updated remote-tracking refs",
            ),
        ));
        cmd = cmd.subcommand(<StatusArgs as clap::Args>::augment_args(
            clap::Command::new("status").about("Show what changed in the working copy"),
        ));
        cmd = cmd.subcommand(<ContextArgs as clap::Args>::augment_args(
            clap::Command::new("context")
                .about("Show a read-only, budget-capped repository orientation packet"),
        ));
        cmd = cmd.subcommand(<DiffArgs as clap::Args>::augment_args(
            clap::Command::new("diff")
                .about("Show line-level changes in the working copy or between revisions"),
        ));
        cmd = cmd.subcommand(<ShowArgs as clap::Args>::augment_args(
            clap::Command::new("show")
                .about("Show revision metadata, signer provenance, and diff output"),
        ));
        cmd = cmd.subcommand(<RangeDiffArgs as clap::Args>::augment_args(clap::Command::new("range-diff").about("Compare two revision ranges or a revision against its predecessor using Change_IDs")));
        cmd = cmd.subcommand(<SaveArgs as clap::Args>::augment_args(
            clap::Command::new("save").about("Describe the current change and start a new one"),
        ));
        cmd = cmd.subcommand(<BranchArgs as clap::Args>::augment_args(
            clap::Command::new("branch")
                .about("List, create, move, or delete named branches")
                .visible_alias("bookmark"),
        ));
        cmd = cmd.subcommand(<SwitchArgs as clap::Args>::augment_args(
            clap::Command::new("switch")
                .about("Switch the working copy onto a branch or revision")
                .visible_alias("checkout"),
        ));
        cmd = cmd.subcommand(<EditArgs as clap::Args>::augment_args(
            clap::Command::new("edit")
                .about("Position the working copy directly on a revision for in-place editing"),
        ));
        cmd = cmd.subcommand(<StepArgs as clap::Args>::augment_args(
            clap::Command::new("next")
                .about("Step the working-copy parent forward to a child revision"),
        ));
        cmd = cmd.subcommand(<StepArgs as clap::Args>::augment_args(
            clap::Command::new("prev")
                .about("Step the working-copy parent backward to a parent revision"),
        ));
        cmd = cmd.subcommand(<StashArgs as clap::Args>::augment_args(
            clap::Command::new("stash")
                .about("Stash, list, pop, or drop uncommitted working-copy edits"),
        ));
        cmd = cmd.subcommand(<DescribeArgs as clap::Args>::augment_args(
            clap::Command::new("describe").about("Update the description of a revision"),
        ));
        cmd = cmd.subcommand(<SquashArgs as clap::Args>::augment_args(
            clap::Command::new("squash").about("Fold changes from one revision into another"),
        ));
        cmd = cmd.subcommand(<AbsorbArgs as clap::Args>::augment_args(
            clap::Command::new("absorb").about(
                "Conservatively fold unambiguous hunks into their originating ancestor revisions",
            ),
        ));
        cmd = cmd.subcommand(<FixArgs as clap::Args>::augment_args(
            clap::Command::new("fix")
                .about("Format matching files across mutable revisions in one signed operation"),
        ));
        cmd = cmd.subcommand(<SplitArgs as clap::Args>::augment_args(
            clap::Command::new("split")
                .about("Partition a revision into two sequential revisions by path or hunk"),
        ));
        cmd = cmd.subcommand(<AbandonArgs as clap::Args>::augment_args(
            clap::Command::new("abandon")
                .about("Remove revisions from the active history and reparent their children"),
        ));
        cmd = cmd.subcommand(<RebaseArgs as clap::Args>::augment_args(
            clap::Command::new("rebase")
                .about("Rebase revisions onto a new destination, preserving conflicts"),
        ));
        cmd = cmd.subcommand(<MergeArgs as clap::Args>::augment_args(
            clap::Command::new("merge")
                .about("Merge two or more revisions into a multi-parent change"),
        ));
        cmd = cmd.subcommand(<DuplicateArgs as clap::Args>::augment_args(
            clap::Command::new("duplicate")
                .about("Copy revisions with new Change_IDs, optionally onto a new destination"),
        ));
        cmd = cmd.subcommand(<CherryPickArgs as clap::Args>::augment_args(
            clap::Command::new("cherry-pick")
                .about("Replay revisions linearly onto the active branch or working copy")
                .visible_alias("pick"),
        ));
        cmd = cmd.subcommand(<RevertArgs as clap::Args>::augment_args(
            clap::Command::new("revert")
                .about("Create inverse commits that undo the changes of one or more revisions")
                .visible_alias("backout"),
        ));
        cmd = cmd.subcommand(<ResolveArgs as clap::Args>::augment_args(
            clap::Command::new("resolve").about("Inspect and resolve working-copy conflicts"),
        ));
        cmd = cmd.subcommand(<RestoreArgs as clap::Args>::augment_args(
            clap::Command::new("restore").about("Take files back from another revision"),
        ));
        cmd = cmd.subcommand(<CleanArgs as clap::Args>::augment_args(
            clap::Command::new("clean").about(
                "Preview or remove ignored and oversized untracked artifacts from the working copy",
            ),
        ));
        cmd = cmd.subcommand(<ShelveCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("shelve")
                .about("Park and reapply uncommitted working-copy edits as named local shelves")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<ApplyArgs as clap::Args>::augment_args(
            clap::Command::new("apply").about("Apply unified diff patches to the working copy"),
        ));
        cmd = cmd.subcommand(<UndoArgs as clap::Args>::augment_args(
            clap::Command::new("undo").about("Take back the last step, files included"),
        ));
        cmd = cmd.subcommand(<RedoArgs as clap::Args>::augment_args(
            clap::Command::new("redo").about("Redo the last undone step, files included"),
        ));
        cmd = cmd.subcommand(<LogArgs as clap::Args>::augment_args(
            clap::Command::new("log").about("List revisions or operations"),
        ));
        cmd = cmd.subcommand(<EvologArgs as clap::Args>::augment_args(
            clap::Command::new("evolog")
                .about("Show the predecessor evolution history of a change"),
        ));
        cmd = cmd.subcommand(<OpCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("op")
                .about("Inspect signed operations and compare repository views between operations")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<WhoArgs as clap::Args>::augment_args(
            clap::Command::new("who").about("Show this computer's key, or who changed a path"),
        ));
        cmd = cmd.subcommand(<VerifyArgs as clap::Args>::augment_args(
            clap::Command::new("verify").about("Check the whole repository offline"),
        ));
        cmd = cmd.subcommand(<ProvenanceArgs as clap::Args>::augment_args(clap::Command::new("provenance").about("Summarize signed human and agent provenance for a revision range (Git metadata is advisory until verified offline)")));
        cmd = cmd.subcommand(<GcArgs as clap::Args>::augment_args(
            clap::Command::new("gc")
                .about("Pack loose objects into compressed packfiles and clean up stale files"),
        ));
        cmd = cmd.subcommand(<DoctorArgs as clap::Args>::augment_args(clap::Command::new("doctor").about("Check local environment, repository health, stranded work, and stale locks (read-only by default; supports --fix)")));
        cmd = cmd.subcommand(<ConfigCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("config")
                .about("Inspect or update repository configuration in `.ord/config`")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<ProofCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("proof")
                .about("Create, warrant, verify, protect, or show proof bundles")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<BundleCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("bundle")
                .about("Create, verify, or import signed offline history bundles")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<VersionArgs as clap::Args>::augment_args(
            clap::Command::new("version").about("Identify this Ordinality binary"),
        ));
        cmd = cmd.subcommand(<AgentArgs as clap::Args>::augment_args(
            clap::Command::new("agent").about("Run a command (a coding agent) under its own key"),
        ));
        let mut sub = <HostedCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("hosted")
                .subcommand_required(true)
                .arg_required_else_help(true),
        )
        .about(HOSTED_ABOUT)
        .long_about(HOSTED_LONG_ABOUT);
        #[cfg(not(feature = "hosted-client"))]
        {
            sub = sub.hide(true);
        }
        cmd = cmd.subcommand(sub);
        cmd = cmd.subcommand(<GitCommand as clap::Subcommand>::augment_subcommands(clap::Command::new("git").about("Set up, sync, fetch, push, or inspect commit mappings for a colocated Git repository").subcommand_required(true).arg_required_else_help(true)));
        cmd = cmd.subcommand(<SparseCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("sparse")
                .about("Manage Git sparse-checkout patterns in a colocated repository")
                .hide(true)
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<PrCommand as clap::Subcommand>::augment_subcommands(clap::Command::new("pr").about("Check readiness and manage pull/merge requests across GitHub, GitLab, Gitea, Forgejo, Azure DevOps, Bitbucket Cloud, and Bitbucket Data Center (gh, glab, tea, az)").subcommand_required(true).arg_required_else_help(true)));
        cmd = cmd.subcommand(<FileCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("file")
                .about("Inspect files at any revision without modifying the working copy")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<FileAnnotateArgs as clap::Args>::augment_args(clap::Command::new("blame").about("Attribute each line of a file to its originating revision and signer (alias for `ord file annotate`)")));
        cmd = cmd.subcommand(<ArchiveArgs as clap::Args>::augment_args(
            clap::Command::new("archive").about(
                "Export a reproducible `.tar`, `.tar.gz`, or `.zip` source archive from a revision (read-only)",
            ),
        ));
        cmd = cmd.subcommand(<TagCommand as clap::Subcommand>::augment_subcommands(clap::Command::new("tag").about("Create, list, inspect, verify, or delete lightweight, annotated, and signed tags").subcommand_required(true).arg_required_else_help(true)));
        cmd = cmd.subcommand(<KeyCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("key")
                .about("Export, list, label, and manage local trust for signer keys")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<RehearseCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("rehearse")
                .about("Rehearse integrating several candidates without changing anything")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<BisectCommand as clap::Subcommand>::augment_subcommands(clap::Command::new("bisect").about("Binary-search revision history to isolate a regression without recording operations").subcommand_required(true).arg_required_else_help(true)));
        cmd = cmd.subcommand(<WorkspaceCommand as clap::Subcommand>::augment_subcommands(
            clap::Command::new("workspace")
                .about("Add, list, forget, or update linked workspaces sharing this repository")
                .subcommand_required(true)
                .arg_required_else_help(true),
        ));
        cmd = cmd.subcommand(<CompletionsArgs as clap::Args>::augment_args(
            clap::Command::new("completions")
                .about("Generate shell completion scripts for bash, zsh, fish, or powershell"),
        ));
        cmd = cmd.subcommand(<BugreportArgs as clap::Args>::augment_args(
            clap::Command::new("bugreport")
                .about("Generate a sanitized diagnostic bundle for bug reports (read-only)"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "init"
                | "clone"
                | "fetch"
                | "pull"
                | "push"
                | "status"
                | "context"
                | "diff"
                | "show"
                | "range-diff"
                | "save"
                | "branch"
                | "switch"
                | "edit"
                | "next"
                | "prev"
                | "stash"
                | "describe"
                | "squash"
                | "absorb"
                | "fix"
                | "split"
                | "abandon"
                | "rebase"
                | "merge"
                | "duplicate"
                | "cherry-pick"
                | "revert"
                | "resolve"
                | "restore"
                | "clean"
                | "shelve"
                | "apply"
                | "undo"
                | "redo"
                | "log"
                | "evolog"
                | "op"
                | "who"
                | "verify"
                | "provenance"
                | "gc"
                | "doctor"
                | "config"
                | "proof"
                | "bundle"
                | "version"
                | "agent"
                | "hosted"
                | "git"
                | "sparse"
                | "pr"
                | "file"
                | "blame"
                | "archive"
                | "tag"
                | "key"
                | "rehearse"
                | "bisect"
                | "workspace"
                | "completions"
                | "bugreport"
        )
    }
}

impl clap::FromArgMatches for Command {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "init" => Ok(Self::Init(
                <InitArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "clone" => Ok(Self::Clone(
                <CloneArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "fetch" => Ok(Self::Fetch(
                <FetchArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "pull" => Ok(Self::Pull(
                <PullArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "push" => Ok(Self::Push(
                <PushArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "status" => Ok(Self::Status(
                <StatusArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "context" => Ok(Self::Context(
                <ContextArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "diff" => Ok(Self::Diff(
                <DiffArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "show" => Ok(Self::Show(
                <ShowArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "range-diff" => Ok(Self::RangeDiff(
                <RangeDiffArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "save" => Ok(Self::Save(
                <SaveArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "branch" => Ok(Self::Branch(
                <BranchArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "switch" => Ok(Self::Switch(
                <SwitchArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "edit" => Ok(Self::Edit(
                <EditArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "next" => Ok(Self::Next(
                <StepArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "prev" => Ok(Self::Prev(
                <StepArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "stash" => Ok(Self::Stash(
                <StashArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "describe" => Ok(Self::Describe(
                <DescribeArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "squash" => Ok(Self::Squash(
                <SquashArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "absorb" => Ok(Self::Absorb(
                <AbsorbArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "fix" => Ok(Self::Fix(
                <FixArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "split" => Ok(Self::Split(
                <SplitArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "abandon" => Ok(Self::Abandon(
                <AbandonArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "rebase" => Ok(Self::Rebase(
                <RebaseArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "merge" => Ok(Self::Merge(
                <MergeArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "duplicate" => Ok(Self::Duplicate(
                <DuplicateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "cherry-pick" => Ok(Self::CherryPick(
                <CherryPickArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "revert" => Ok(Self::Revert(
                <RevertArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "resolve" => Ok(Self::Resolve(
                <ResolveArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "restore" => Ok(Self::Restore(
                <RestoreArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "clean" => Ok(Self::Clean(
                <CleanArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "shelve" => Ok(Self::Shelve(
                <ShelveCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "apply" => Ok(Self::Apply(
                <ApplyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "undo" => Ok(Self::Undo(
                <UndoArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "redo" => Ok(Self::Redo(
                <RedoArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "log" => Ok(Self::Log(
                <LogArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "evolog" => Ok(Self::Evolog(
                <EvologArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "op" => Ok(Self::Op(
                <OpCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "who" => Ok(Self::Who(
                <WhoArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "verify" => Ok(Self::Verify(
                <VerifyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "provenance" => Ok(Self::Provenance(
                <ProvenanceArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "gc" => Ok(Self::Gc(
                <GcArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "doctor" => Ok(Self::Doctor(
                <DoctorArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "config" => Ok(Self::Config(
                <ConfigCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "proof" => Ok(Self::Proof(
                <ProofCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "bundle" => Ok(Self::Bundle(
                <BundleCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "version" => Ok(Self::Version(
                <VersionArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "agent" => Ok(Self::Agent(Box::new(
                <AgentArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            ))),
            "hosted" => Ok(Self::Hosted(Box::new(
                <HostedCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            ))),
            "git" => Ok(Self::Git(
                <GitCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "sparse" => Ok(Self::Sparse(
                <SparseCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "pr" => Ok(Self::Pr(
                <PrCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "file" => Ok(Self::File(
                <FileCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "blame" => Ok(Self::Blame(
                <FileAnnotateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "archive" => Ok(Self::Archive(
                <ArchiveArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "tag" => Ok(Self::Tag(
                <TagCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "key" => Ok(Self::Key(
                <KeyCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "rehearse" => Ok(Self::Rehearse(
                <RehearseCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "bisect" => Ok(Self::Bisect(
                <BisectCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "workspace" => Ok(Self::Workspace(
                <WorkspaceCommand as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "completions" => Ok(Self::Completions(
                <CompletionsArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "bugreport" => Ok(Self::Bugreport(
                <BugreportArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

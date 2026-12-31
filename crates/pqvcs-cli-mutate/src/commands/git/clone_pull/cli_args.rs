//! Manual `clap` trait implementations for `clone_pull`.

use super::{CloneArgs, PullArgs};

impl clap::Args for CloneArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("url")
                .required(true)
                .value_name("URL")
                .help("Remote repository URL or local path to clone"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::path("directory").value_name("DIRECTORY").help("Target directory to clone into (defaults to the repository name derived from URL)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("branch")
                .short('b')
                .long("branch")
                .value_name("BRANCH")
                .help("Branch to check out after cloning"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u32_arg("depth").long("depth").value_name("DEPTH").help("Create a shallow clone with history truncated to the specified number of commits"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("filter").long("filter").value_name("SPEC").help("Create a partial clone omitting objects matching the Git filter spec (e.g. `blob:none`, `tree:0`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("sparse")
                .long("sparse")
                .help(
                    "Initialize a sparse checkout with only root-level files populated initially",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("single_branch")
                .long("single-branch")
                .help("Clone only the history leading to the tip of a single branch"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("recursive")
                .long("recursive")
                .help("Initialize and clone submodules recursively"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for CloneArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            url: pqvcs_cli_runtime::cli_args::take_req(matches, "url")?,
            directory: pqvcs_cli_runtime::cli_args::take_opt(matches, "directory")?,
            branch: pqvcs_cli_runtime::cli_args::take_opt(matches, "branch")?,
            depth: pqvcs_cli_runtime::cli_args::take_opt(matches, "depth")?,
            filter: pqvcs_cli_runtime::cli_args::take_opt(matches, "filter")?,
            sparse: pqvcs_cli_runtime::cli_args::take_flag(matches, "sparse"),
            single_branch: pqvcs_cli_runtime::cli_args::take_flag(matches, "single_branch"),
            recursive: pqvcs_cli_runtime::cli_args::take_flag(matches, "recursive"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PullArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("rebase")
                .long("rebase")
                .conflicts_with_all(["ff_only", "merge"])
                .help("Rebase local commits onto the upstream branch when diverged"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("merge")
                .long("merge")
                .conflicts_with_all(["rebase", "ff_only", "stack"])
                .help(
                    "Create a native merge revision when local and upstream branches have diverged",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("ff_only")
                .long("ff-only")
                .conflicts_with_all(["rebase", "merge", "stack"])
                .help(
                    "Refuse to rebase or merge; fail if a fast-forward is not possible (default)",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stack")
                .long("stack")
                .conflicts_with_all(["merge", "ff_only"])
                .help("Fetch trunk and restack all local branches in the current stack onto trunk"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("prune").long("prune").help("Prune stale remote-tracking refs and remove local branches whose upstream is gone and merged into trunk"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .long("force")
                .help(
                    "Allow pull during an active Git operation or with unsaved working-copy edits",
                ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what pull would change without fetching or modifying the repository or working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_reuse_resolutions").long("no-reuse-resolutions").help("Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("remote").value_name("REMOTE").help("Remote name to fetch from (defaults to the current branch's configured remote or `origin`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("branch").value_name("BRANCH").help("Remote branch name to integrate (defaults to the current branch's upstream branch or remote trunk)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PullArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            rebase: pqvcs_cli_runtime::cli_args::take_flag(matches, "rebase"),
            merge: pqvcs_cli_runtime::cli_args::take_flag(matches, "merge"),
            ff_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "ff_only"),
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            prune: pqvcs_cli_runtime::cli_args::take_flag(matches, "prune"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            no_reuse_resolutions: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "no_reuse_resolutions",
            ),
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            branch: pqvcs_cli_runtime::cli_args::take_opt(matches, "branch")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

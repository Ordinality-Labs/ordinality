//! Manual `clap` trait implementations for `git`.

use super::{
    CloneArgs, ColocateArgs, FetchArgs, GitCommand, LfsArgs, MappingArgs, PullArgs, PushArgs,
    RemoteArgs, SetupSigningArgs, SparseArgs, SubmoduleArgs, SyncArgs,
};

impl clap::Subcommand for GitCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<ColocateArgs as clap::Args>::augment_args(
            clap::Command::new("colocate").about("Set up colocation with Git"),
        ));
        cmd = cmd.subcommand(<SyncArgs as clap::Args>::augment_args(
            clap::Command::new("sync").about("Import from and export to colocated Git"),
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
        cmd = cmd.subcommand(<RemoteArgs as clap::Args>::augment_args(clap::Command::new("remote").about("List, add, remove, rename, update URLs, or inspect Git remotes in a colocated repository")));
        cmd = cmd.subcommand(<LfsArgs as clap::Args>::augment_args(
            clap::Command::new("lfs")
                .about("Delegate Git LFS operations and keep Ordinality synchronized"),
        ));
        cmd = cmd.subcommand(<SubmoduleArgs as clap::Args>::augment_args(
            clap::Command::new("submodule")
                .about("Delegate Git submodule operations and keep Ordinality synchronized"),
        ));
        cmd = cmd.subcommand(<SparseArgs as clap::Args>::augment_args(
            clap::Command::new("sparse")
                .about("Manage Git sparse-checkout patterns in a colocated repository"),
        ));
        cmd = cmd.subcommand(<MappingArgs as clap::Args>::augment_args(
            clap::Command::new("mapping")
                .about("List every Git commit the Repository records, with its Revision"),
        ));
        cmd = cmd.subcommand(<SetupSigningArgs as clap::Args>::augment_args(
            clap::Command::new("setup-signing").about(
                "Configure forge-compatible SSH (or dual SSH + .pqsig) Git commit and tag signing",
            ),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(
            name,
            "colocate"
                | "sync"
                | "clone"
                | "fetch"
                | "pull"
                | "push"
                | "remote"
                | "lfs"
                | "submodule"
                | "sparse"
                | "mapping"
                | "setup-signing"
        )
    }
}

impl clap::FromArgMatches for GitCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "colocate" => Ok(Self::Colocate(
                <ColocateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "sync" => Ok(Self::Sync(
                <SyncArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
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
            "remote" => Ok(Self::Remote(
                <RemoteArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "lfs" => Ok(Self::Lfs(
                <LfsArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "submodule" => Ok(Self::Submodule(
                <SubmoduleArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "sparse" => Ok(Self::Sparse(
                <SparseArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "mapping" => Ok(Self::Mapping(
                <MappingArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "setup-signing" => Ok(Self::SetupSigning(
                <SetupSigningArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for ColocateArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for ColocateArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for SyncArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("allow_unavailable").long("allow-unavailable").help("Exit 0 with a degraded status message when Git is unavailable or refuses repository ownership"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SyncArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            allow_unavailable: pqvcs_cli_runtime::cli_args::take_flag(matches, "allow_unavailable"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for FetchArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("prune")
                .long("prune")
                .help("Remove remote-tracking references that no longer exist on the remote"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("all")
                .long("all")
                .conflicts_with("remote")
                .help("Fetch all configured remotes"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("remote")
                .value_name("REMOTE")
                .help("Remote name to fetch from (defaults to Git's configured remote)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("refspecs")
                .num_args(0..)
                .value_name("REFSPECS")
                .help("Optional refspecs to fetch"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for FetchArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            prune: pqvcs_cli_runtime::cli_args::take_flag(matches, "prune"),
            all: pqvcs_cli_runtime::cli_args::take_flag(matches, "all"),
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            refspecs: pqvcs_cli_runtime::cli_args::take_vec(matches, "refspecs")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for PushArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stack")
                .long("stack")
                .conflicts_with_all(["refspecs", "tags", "delete"])
                .help("Push all local branches in the current stack using `--force-with-lease`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("tags")
                .long("tags")
                .conflicts_with_all(["stack", "delete"])
                .help("Push all local tags (`refs/tags/*`) to the remote"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("delete")
                .short('d')
                .long("delete")
                .value_name("REF")
                .conflicts_with_all(["stack", "tags", "set_upstream", "refspecs"])
                .help("Delete the specified ref(s) on the remote"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help("Force-update remote refs safely using `--force-with-lease`"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("set_upstream")
                .short('u')
                .long("set-upstream")
                .help("Set upstream tracking for pushed branches"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help("Show the target remote, planned branches, and force mode without pushing"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("include_trunk")
                .long("include-trunk")
                .requires("stack")
                .help("Include the remote's trunk branch when pushing with `--stack`"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_verify").long("no-verify").help("Skip repository `pre-push` hooks (allowed for human device signers only; refused in `ord agent` runs)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("remote").value_name("REMOTE").help("Remote name to push to (defaults to the branch's configured remote or `origin`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("refspecs")
                .num_args(0..)
                .value_name("REFSPECS")
                .help("Optional refspecs to push (defaults to the current branch)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PushArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            stack: pqvcs_cli_runtime::cli_args::take_flag(matches, "stack"),
            tags: pqvcs_cli_runtime::cli_args::take_flag(matches, "tags"),
            delete: pqvcs_cli_runtime::cli_args::take_vec(matches, "delete")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            set_upstream: pqvcs_cli_runtime::cli_args::take_flag(matches, "set_upstream"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            include_trunk: pqvcs_cli_runtime::cli_args::take_flag(matches, "include_trunk"),
            no_verify: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_verify"),
            remote: pqvcs_cli_runtime::cli_args::take_opt(matches, "remote")?,
            refspecs: pqvcs_cli_runtime::cli_args::take_vec(matches, "refspecs")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for SparseArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd =
            <crate::commands::sparse::SparseCommand as clap::Subcommand>::augment_subcommands(cmd)
                .subcommand_required(true);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SparseArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            command: <crate::commands::sparse::SparseCommand as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for MappingArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for MappingArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(_matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {})
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

use super::UndoArgs;

impl clap::Args for UndoArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.group(clap::ArgGroup::new("confirmable_undo").args([
            "selective",
            "run",
            "revision",
        ]));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("op")
                .long("op")
                .value_name("OP")
                .conflicts_with_all(["run", "revision"])
                .help("Undo this Operation (an Op_ID prefix) instead of the latest one"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("selective").long("selective").conflicts_with_all(["run", "revision"]).requires("op").help("Undo only the target operation's file changes via 3-way merge, keeping newer operations"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("run")
                .long("run")
                .value_name("RUN")
                .conflicts_with_all(["op", "revision"])
                .help("Undo one agent run's file changes (a Run_ID prefix)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .conflicts_with_all(["op", "run"])
                .help("Undo a single revision's file changes via 3-way merge, keeping later edits"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::usize_arg("parent").long("parent").value_name("N").conflicts_with_all(["op", "run"]).requires("revision").help("Parent index (1-based) to reverse against when --revision names a merge revision"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("yes")
                .short('y')
                .long("yes")
                .help("Apply the undo without prompting for confirmation"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("force")
                .short('f')
                .long("force")
                .help(
                    "Allow undo during an active Git operation (overrides the Git-operation guard)",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help(
                    "Show what undo would change without modifying the repository or working copy",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("stat")
                .long("stat")
                .help("Show per-file diffstat for the undo preview or summary"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("patch")
                .short('p')
                .long("patch")
                .help("Show unified patches for the undo preview or summary"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("interactive")
                .short('i')
                .long("interactive")
                .conflicts_with_all(["hunks", "dry_run", "json"])
                .help("Interactively pick an operation to undo, or select diff hunks with --selective/--run/--revision"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("hunks")
                .long("hunks")
                .action(clap::ArgAction::Append)
                .value_name("SPEC")
                .requires("confirmable_undo")
                .help("Non-interactively select hunks to undo (`<path>:<indices>`, e.g. `src/lib.rs:1,3`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("exclude")
                .long("exclude")
                .value_name("PATH")
                .requires("confirmable_undo")
                .help(
                    "Exclude these file or directory paths when undoing an agent run, revision, or selective operation",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::paths("paths")
                .num_args(0..)
                .value_name("PATH")
                .requires("confirmable_undo")
                .help("Undo only these file or directory paths from the agent run, revision, or selective operation"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for UndoArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let op = pqvcs_cli_runtime::cli_args::take_opt(matches, "op")?;
        let selective = pqvcs_cli_runtime::cli_args::take_flag(matches, "selective");
        let interactive = pqvcs_cli_runtime::cli_args::take_flag(matches, "interactive");
        if interactive && op.is_some() && !selective {
            return Err(clap::Error::raw(
                clap::error::ErrorKind::ArgumentConflict,
                "the argument '--interactive' cannot be used with '--op <OP>' unless '--selective' is also passed\n",
            ));
        }
        Ok(Self {
            op,
            selective,
            run: pqvcs_cli_runtime::cli_args::take_opt(matches, "run")?,
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            parent: pqvcs_cli_runtime::cli_args::take_opt(matches, "parent")?,
            yes: pqvcs_cli_runtime::cli_args::take_flag(matches, "yes"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            stat: pqvcs_cli_runtime::cli_args::take_flag(matches, "stat"),
            patch: pqvcs_cli_runtime::cli_args::take_flag(matches, "patch"),
            interactive,
            hunks: pqvcs_cli_runtime::cli_args::take_vec(matches, "hunks")?,
            exclude: pqvcs_cli_runtime::cli_args::take_vec(matches, "exclude")?,
            paths: pqvcs_cli_runtime::cli_args::take_vec(matches, "paths")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

//! Manual `clap` trait implementations for `switch`.

use super::SwitchArgs;

impl clap::Args for SwitchArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("target").value_name("TARGET").required_unless_present("detach").help("Branch name to switch to (or create with `-c`), or revision to detach at with `--detach`"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("create")
                .short('c')
                .long("create")
                .conflicts_with("detach")
                .help("Create a new branch named `<TARGET>` and switch to it"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("detach").long("detach").conflicts_with("create").help("Detach HEAD at the target revision (defaults to `@-` when `<TARGET>` is omitted)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("revision").short('r').long("revision").value_name("REV").requires("create").help("Starting revision when creating a branch with `-c`/`--create` (defaults to `@-`)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("track").long("track").value_name("UPSTREAM").requires("create").help("Configure upstream tracking for the newly created branch (requires `-c`/`--create`)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("carry")
                .long("carry")
                .conflicts_with("discard")
                .help("Carry unsaved working-copy edits onto the target branch or revision"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("discard").long("discard").conflicts_with("carry").help("Discard unsaved working-copy edits into an unreferenced snapshot revision and switch cleanly"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Preview planned branch and working-copy changes without mutating `.ord/`, `.git/`, or the working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow switching during an active Git merge/rebase or to a branch checked out in another workspace"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SwitchArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            target: pqvcs_cli_runtime::cli_args::take_opt(matches, "target")?,
            create: pqvcs_cli_runtime::cli_args::take_flag(matches, "create"),
            detach: pqvcs_cli_runtime::cli_args::take_flag(matches, "detach"),
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            track: pqvcs_cli_runtime::cli_args::take_opt(matches, "track")?,
            carry: pqvcs_cli_runtime::cli_args::take_flag(matches, "carry"),
            discard: pqvcs_cli_runtime::cli_args::take_flag(matches, "discard"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

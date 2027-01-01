//! Manual `clap` trait implementations for `rebase`.

use clap::{ArgAction, ArgGroup};

use super::RebaseArgs;

impl clap::Args for RebaseArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.group(ArgGroup::new("selection").args(["revision", "source", "branch"]));
        cmd = cmd.group(ArgGroup::new("placement").args([
            "destination",
            "insert_after",
            "insert_before",
        ]));
        cmd = cmd.group(
            ArgGroup::new("base_mode")
                .args(["interactive", "autosquash"])
                .multiple(true),
        );
        cmd = cmd.group(
            ArgGroup::new("mode")
                .args([
                    "destination",
                    "insert_after",
                    "insert_before",
                    "interactive",
                    "autosquash",
                    "exec",
                    "continue_rebase",
                    "abort",
                ])
                .multiple(true)
                .required(true),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revision")
                .short('r')
                .long("revision")
                .value_name("REV")
                .help("Rebase only this revision; its descendants are rebased onto its parents"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("source")
                .short('s')
                .long("source")
                .value_name("REV")
                .help("Rebase this revision and all of its descendants"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("branch")
                .short('b')
                .long("branch")
                .value_name("REV")
                .help(
                    "Rebase the whole branch containing this revision relative to the destination",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::strings("destination")
                .short('d')
                .long("destination")
                .action(ArgAction::Append)
                .value_name("DEST")
                .num_args(1..)
                .help("Destination revision(s) to rebase onto (may be repeated)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("insert_after").short('A').long("insert-after").value_name("REV").help("Splice moved revision(s) immediately after REV, reparenting REV's children onto the moved tip"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("insert_before").short('B').long("insert-before").value_name("REV").help("Splice moved revision(s) immediately before REV, reparenting REV onto the moved tip"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("interactive")
                .short('i')
                .long("interactive")
                .conflicts_with_all([
                    "insert_after",
                    "insert_before",
                    "continue_rebase",
                    "abort",
                    "dry_run",
                ])
                .help("Edit a linear stack plan interactively in your configured editor"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("base")
                .value_name("BASE")
                .requires("base_mode")
                .help("Base revision for interactive or `--autosquash` rebase (`ord rebase -i <BASE>` / `ord rebase --autosquash <BASE>`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("autosquash")
                .long("autosquash")
                .conflicts_with_all([
                    "no_autosquash",
                    "insert_after",
                    "insert_before",
                    "continue_rebase",
                    "abort",
                    "dry_run",
                ])
                .help(
                    "Automatically reorder and mark `fixup!`/`squash!` commits below their targets",
                ),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_autosquash")
                .long("no-autosquash")
                .conflicts_with("autosquash")
                .help("Disable automatic reordering of `fixup!`/`squash!` commits (overrides `rebase.auto_squash`)"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("exec").long("exec").action(ArgAction::Append).value_name("CMD").conflicts_with_all(["insert_after", "insert_before", "continue_rebase", "abort", "dry_run"]).help("Run a shell command after each rebased commit (may be repeated); pauses on failure"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("continue_rebase").long("continue").conflicts_with_all(["abort", "destination", "insert_after", "insert_before", "revision", "source", "branch", "dry_run"]).help("Resume a paused interactive or `--exec` rebase after editing or resolving conflicts"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("abort")
                .long("abort")
                .conflicts_with_all([
                    "continue_rebase",
                    "destination",
                    "insert_after",
                    "insert_before",
                    "revision",
                    "source",
                    "branch",
                    "dry_run",
                ])
                .help(
                    "Abort a paused interactive or `--exec` rebase and restore the original view",
                ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow rebase during an active Git operation (overrides the Git-operation guard), or remove an unreadable `.ord/rebase-state` directly when used with `--abort`"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Show what rebase would change without modifying the repository or working copy"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_reuse_resolutions").long("no-reuse-resolutions").help("Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for RebaseArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            source: pqvcs_cli_runtime::cli_args::take_opt(matches, "source")?,
            branch: pqvcs_cli_runtime::cli_args::take_opt(matches, "branch")?,
            destination: pqvcs_cli_runtime::cli_args::take_vec(matches, "destination")?,
            insert_after: pqvcs_cli_runtime::cli_args::take_opt(matches, "insert_after")?,
            insert_before: pqvcs_cli_runtime::cli_args::take_opt(matches, "insert_before")?,
            interactive: pqvcs_cli_runtime::cli_args::take_flag(matches, "interactive"),
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            autosquash: pqvcs_cli_runtime::cli_args::take_flag(matches, "autosquash"),
            no_autosquash: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_autosquash"),
            exec: pqvcs_cli_runtime::cli_args::take_vec(matches, "exec")?,
            continue_rebase: pqvcs_cli_runtime::cli_args::take_flag(matches, "continue_rebase"),
            abort: pqvcs_cli_runtime::cli_args::take_flag(matches, "abort"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            no_reuse_resolutions: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "no_reuse_resolutions",
            ),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

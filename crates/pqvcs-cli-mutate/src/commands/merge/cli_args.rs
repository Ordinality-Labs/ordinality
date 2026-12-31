//! Manual `clap` trait implementations for `merge`.

use super::{MergeArgs, MessageArgs};

impl clap::Args for MergeArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::strings("revisions").value_name("REV").num_args(1..).conflicts_with_all(["from_rehearsal", "wave", "strict_all_candidates"]).required_unless_present("from_rehearsal").help("Revision(s) to merge. Pass one revision to merge into the current line of work, or two or more revisions to create an explicit multi-parent merge"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("from_rehearsal")
                .long("from-rehearsal")
                .value_name("PATH")
                .conflicts_with("revisions")
                .requires("wave")
                .help("Land a verified wave from a saved `ord rehearse plan --json` file"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::usize_arg("wave")
                .long("wave")
                .value_name("N")
                .conflicts_with("revisions")
                .requires("from_rehearsal")
                .help("1-indexed wave number to land from `--from-rehearsal`"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("strict_all_candidates").long("strict-all-candidates").conflicts_with("revisions").requires("from_rehearsal").help("Verify every candidate in the rehearsal plan for drift, not only the pinned base and target wave members"));
        cmd = <MessageArgs as clap::Args>::augment_args(cmd);
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_ff")
                .long("no-ff")
                .help("Create a merge revision even when fast-forward is possible"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow merge during an active Git operation (overrides the Git-operation guard)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("dry_run")
                .short('n')
                .long("dry-run")
                .help(
                    "Show what merge would change without modifying the repository or working copy",
                ),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_reuse_resolutions").long("no-reuse-resolutions").help("Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for MergeArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revisions: pqvcs_cli_runtime::cli_args::take_vec(matches, "revisions")?,
            from_rehearsal: pqvcs_cli_runtime::cli_args::take_opt(matches, "from_rehearsal")?,
            wave: pqvcs_cli_runtime::cli_args::take_opt(matches, "wave")?,
            strict_all_candidates: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "strict_all_candidates",
            ),
            message: <MessageArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
            no_ff: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_ff"),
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

//! Manual `clap` trait implementations for `sync`.

use super::{ForgeOverrideArgs, PrSyncArgs};

impl clap::Args for PrSyncArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("base")
                .long("base")
                .value_name("BRANCH")
                .help("Override the trunk / base branch (defaults to remote trunk or `main`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_push")
                .long("no-push")
                .help("Skip pushing rebased branches to the Git remote"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Print planned sync actions without fetching, mutating branches, pushing, or editing PRs"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("no_reuse_resolutions").long("no-reuse-resolutions").help("Disable automatic replay of cached conflict resolutions from `.ord/resolution-cache/`"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("refresh_provenance").long("refresh-provenance").help("Attach or refresh offline-verified Markdown provenance summaries on open pull/merge requests"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("local_trust_only")
                .long("local-trust-only")
                .help("Evaluate only the repository-local trust store when refreshing provenance"),
        );
        cmd = <ForgeOverrideArgs as clap::Args>::augment_args(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for PrSyncArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            base: pqvcs_cli_runtime::cli_args::take_opt(matches, "base")?,
            no_push: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_push"),
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            no_reuse_resolutions: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "no_reuse_resolutions",
            ),
            refresh_provenance: pqvcs_cli_runtime::cli_args::take_flag(
                matches,
                "refresh_provenance",
            ),
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
            overrides: <ForgeOverrideArgs as clap::FromArgMatches>::from_arg_matches_mut(matches)?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

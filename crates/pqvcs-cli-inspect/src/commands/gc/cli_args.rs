//! Manual `clap` trait implementations for `gc`.

use super::{GcArgs, DEFAULT_KEEP_DISCARDED_DAYS};

impl clap::Args for GcArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("dry_run").short('n').long("dry-run").help("Scan reachability and crash artifacts under a read lock without modifying storage"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("verify").long("verify").help("Verify every reachable leaf chunk payload (hash and canonical framing) instead of checking pack index and loose object existence"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::u64_arg("keep_discarded_days").long("keep-discarded-days").value_name("DAYS").default_value({ static DEFAULT: std::sync::OnceLock<String> = std::sync::OnceLock::new(); DEFAULT.get_or_init(|| (DEFAULT_KEEP_DISCARDED_DAYS).to_string()).as_str() }).help("Retain `.discarded-<unix-ms>-<offset>` log recovery sidecars newer than this many days (pass `0` to remove all discarded sidecars)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("full")
                .long("full")
                .help("Force full consolidation of all reachable objects into a single packfile"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").long("force").help("Proceed even when local orphans or recovery markers exist (human-only; refused inside `ord agent` runs; writes a `RESCUE` (9) operation for unsaved working-copy files before pruning)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("prune_ops_before")
                .long("prune-ops-before")
                .value_name("DATE")
                .help("Compact `.ord/oplog` by abandoning operations older than `DATE` before scanning objects"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for GcArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            dry_run: pqvcs_cli_runtime::cli_args::take_flag(matches, "dry_run"),
            verify: pqvcs_cli_runtime::cli_args::take_flag(matches, "verify"),
            keep_discarded_days: pqvcs_cli_runtime::cli_args::take_req(
                matches,
                "keep_discarded_days",
            )?,
            full: pqvcs_cli_runtime::cli_args::take_flag(matches, "full"),
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            prune_ops_before: pqvcs_cli_runtime::cli_args::take_opt(matches, "prune_ops_before")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

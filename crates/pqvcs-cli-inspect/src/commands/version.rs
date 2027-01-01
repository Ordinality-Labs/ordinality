//! `ord version [--json]`: identifies this binary as Ordinality's `ord`.

use crate::error::CliError;
use crate::json;

/// Short build commit SHA embedded at compile time (or `"unknown"` outside Git).
pub(crate) const BUILD_COMMIT_SHA: &str = env!("ORD_GIT_SHA");

/// Version string passed to `clap`, which prepends the `ord` binary name.
pub const CLAP_VERSION: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("ORD_GIT_SHA"),
    ", Ordinality)"
);

/// Single-line CLI identity banner printed by `ord version`, `ord --version`, and `ord -V`.
pub const VERSION_BANNER: &str = concat!(
    "ord ",
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("ORD_GIT_SHA"),
    ", Ordinality)"
);

/// Arguments of `ord version`.
#[derive(Debug, Default)]
pub struct VersionArgs {}

/// Prints the CLI identity. Positive identification matters because `ord` is
/// also the name of unrelated software; installers must not guess from the
/// file name alone.
pub fn version(_args: &VersionArgs, ctx: &super::RunContext) -> Result<(), CliError> {
    if ctx.is_json() {
        return json::print_success_stream(ctx, "version", |w| {
            w.object(|obj| {
                obj.field_str("product", "Ordinality");
                obj.field_str("binary", "ord");
                obj.field_str("version", env!("CARGO_PKG_VERSION"));
                obj.field_str("package", "pqvcs-cli");
                obj.field_str("commit", BUILD_COMMIT_SHA);
            });
        });
    }
    ctx.print_human(&format!("{VERSION_BANNER}\n"))
}

impl clap::Args for VersionArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for VersionArgs {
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

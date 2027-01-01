//! `ord bundle {create, verify, list-refs, import}`: self-contained signed
//! history bundles for offline transfer across air-gapped repositories and
//! agent workflows.

use std::path::PathBuf;

use super::RunContext;
use crate::error::CliError;

mod create;
mod format;
#[cfg(test)]
mod format_tests;
mod import;
#[cfg(test)]
mod import_tests;
mod list_refs;
mod refs;
#[cfg(test)]
mod refs_tests;
mod stage;
#[cfg(test)]
mod vector_tests;
mod verify;

/// Subcommands of `ord bundle`.
#[derive(Debug)]
pub enum BundleCommand {
    /// Export a signed, self-contained revision range to an `.ordb` bundle file.
    Create(BundleCreateArgs),
    /// Verify a signed `.ordb` bundle offline without modifying the repository.
    Verify(BundleVerifyArgs),
    /// List branches, tags, and tips packaged inside a signed `.ordb` bundle offline.
    ListRefs(BundleListRefsArgs),
    /// Verify and import an `.ordb` bundle into the local repository.
    Import(BundleImportArgs),
}

/// Arguments of `ord bundle create`.
#[derive(Debug)]
pub struct BundleCreateArgs {
    /// Revision range or revset to export (for example `main..feature`).
    pub revset: String,
    /// Destination path for the signed `.ordb` bundle file.
    pub output: PathBuf,
    /// Omit packaged branch and tag ref tables from the bundle.
    pub no_refs: bool,
    /// Omit packaged tags and annotated/signed tag objects from the bundle.
    pub no_tags: bool,
}

/// Arguments of `ord bundle verify`.
#[derive(Debug)]
pub struct BundleVerifyArgs {
    /// Path to the `.ordb` bundle file to verify.
    pub path: PathBuf,
    /// Fail if any verified signer or agent delegator is not locally trusted.
    pub trusted_only: bool,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    pub local_trust_only: bool,
}

/// Arguments of `ord bundle list-refs`.
#[derive(Debug)]
pub struct BundleListRefsArgs {
    /// Path to the `.ordb` bundle file to inspect.
    pub path: PathBuf,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    pub local_trust_only: bool,
}

/// Arguments of `ord bundle import`.
#[derive(Debug)]
pub struct BundleImportArgs {
    /// Path to the `.ordb` bundle file to import.
    pub path: PathBuf,
    /// Local branch to create or advance to the imported bundle tip (single-branch mode).
    pub branch: Option<String>,
    /// Prefix to prepend to imported branch names (for example `incoming/`).
    pub prefix: Option<String>,
    /// Skip importing packaged tags.
    pub no_tags: bool,
    /// Specific revision ID or prefix inside the bundle to point `--branch` at when the bundle has multiple tips.
    pub revision: Option<String>,
    /// Allow moving an existing branch (non-fast-forward) or overwriting an existing tag.
    pub force: bool,
    /// Allow importing when a verified signer is not yet trusted via `ord key import` (revoked signers are always refused).
    pub allow_untrusted: bool,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    pub local_trust_only: bool,
}

/// Dispatches an `ord bundle` invocation.
pub fn bundle(cmd: &BundleCommand, ctx: &RunContext) -> Result<(), CliError> {
    match cmd {
        BundleCommand::Create(args) => create::create(args, ctx),
        BundleCommand::Verify(args) => verify::verify(args, ctx),
        BundleCommand::ListRefs(args) => list_refs::list_refs(args, ctx),
        BundleCommand::Import(args) => import::import(args, ctx),
    }
}

impl clap::Subcommand for BundleCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<BundleCreateArgs as clap::Args>::augment_args(
            clap::Command::new("create")
                .about("Export a signed, self-contained revision range to an `.ordb` bundle file"),
        ));
        cmd = cmd.subcommand(<BundleVerifyArgs as clap::Args>::augment_args(
            clap::Command::new("verify")
                .about("Verify a signed `.ordb` bundle offline without modifying the repository"),
        ));
        cmd = cmd.subcommand(<BundleListRefsArgs as clap::Args>::augment_args(
            clap::Command::new("list-refs").about(
                "List branches, tags, and tips packaged inside a signed `.ordb` bundle offline",
            ),
        ));
        cmd = cmd.subcommand(<BundleImportArgs as clap::Args>::augment_args(
            clap::Command::new("import")
                .about("Verify and import an `.ordb` bundle into the local repository"),
        ));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "create" | "verify" | "list-refs" | "import")
    }
}

impl clap::FromArgMatches for BundleCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(pqvcs_cli_runtime::cli_args::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "create" => Ok(Self::Create(
                <BundleCreateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "verify" => Ok(Self::Verify(
                <BundleVerifyArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "list-refs" => Ok(Self::ListRefs(
                <BundleListRefsArgs as clap::FromArgMatches>::from_arg_matches_mut(
                    &mut sub_matches,
                )?,
            )),
            "import" => Ok(Self::Import(
                <BundleImportArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(pqvcs_cli_runtime::cli_args::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BundleCreateArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("revset")
                .required(true)
                .value_name("REVSET")
                .help("Revision range or revset to export (for example `main..feature`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("output")
                .short('o')
                .long("output")
                .required(true)
                .value_name("PATH")
                .help("Destination path for the signed `.ordb` bundle file"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_refs")
                .long("no-refs")
                .help("Omit packaged branch and tag ref tables from the bundle"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_tags")
                .long("no-tags")
                .help("Omit packaged tags and annotated/signed tag objects from the bundle"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BundleCreateArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            revset: pqvcs_cli_runtime::cli_args::take_req(matches, "revset")?,
            output: pqvcs_cli_runtime::cli_args::take_req(matches, "output")?,
            no_refs: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_refs"),
            no_tags: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_tags"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BundleVerifyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Path to the `.ordb` bundle file to verify"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("trusted_only")
                .long("trusted-only")
                .help("Fail if any verified signer or agent delegator is not locally trusted"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("local_trust_only").long("local-trust-only").help("Evaluate only the repository-local trust store without loading the user-global key store"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BundleVerifyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
            trusted_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "trusted_only"),
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BundleListRefsArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Path to the `.ordb` bundle file to inspect"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("local_trust_only").long("local-trust-only").help("Evaluate only the repository-local trust store without loading the user-global key store"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BundleListRefsArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for BundleImportArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::path("path")
                .required(true)
                .value_name("PATH")
                .help("Path to the `.ordb` bundle file to import"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("branch").long("branch").value_name("NAME").help("Local branch to create or advance to the imported bundle tip (single-branch mode)"));
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::string("prefix")
                .long("prefix")
                .value_name("PREFIX")
                .help("Prefix to prepend to imported branch names (for example `incoming/`)"),
        );
        cmd = cmd.arg(
            pqvcs_cli_runtime::cli_args::flag("no_tags")
                .long("no-tags")
                .help("Skip importing packaged tags"),
        );
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::string("revision").short('r').long("revision").value_name("REV").help("Specific revision ID or prefix inside the bundle to point `--branch` at when the bundle has multiple tips"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("force").short('f').long("force").help("Allow moving an existing branch (non-fast-forward) or overwriting an existing tag"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("allow_untrusted").long("allow-untrusted").help("Allow importing when a verified signer is not yet trusted via `ord key import` (revoked signers are always refused)"));
        cmd = cmd.arg(pqvcs_cli_runtime::cli_args::flag("local_trust_only").long("local-trust-only").help("Evaluate only the repository-local trust store without loading the user-global key store"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for BundleImportArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            path: pqvcs_cli_runtime::cli_args::take_req(matches, "path")?,
            branch: pqvcs_cli_runtime::cli_args::take_opt(matches, "branch")?,
            prefix: pqvcs_cli_runtime::cli_args::take_opt(matches, "prefix")?,
            no_tags: pqvcs_cli_runtime::cli_args::take_flag(matches, "no_tags"),
            revision: pqvcs_cli_runtime::cli_args::take_opt(matches, "revision")?,
            force: pqvcs_cli_runtime::cli_args::take_flag(matches, "force"),
            allow_untrusted: pqvcs_cli_runtime::cli_args::take_flag(matches, "allow_untrusted"),
            local_trust_only: pqvcs_cli_runtime::cli_args::take_flag(matches, "local_trust_only"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

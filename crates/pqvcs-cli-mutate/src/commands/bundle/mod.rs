//! `ord bundle {create, verify, list-refs, import}`: self-contained signed
//! history bundles for offline transfer across air-gapped repositories and
//! agent workflows.

use std::path::PathBuf;

use clap::{Args, Subcommand};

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
mod stage;
#[cfg(test)]
mod vector_tests;
mod verify;

/// Subcommands of `ord bundle`.
#[derive(Debug, Subcommand)]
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
#[derive(Debug, Args)]
pub struct BundleCreateArgs {
    /// Revision range or revset to export (for example `main..feature`).
    #[arg(value_name = "REVSET")]
    pub revset: String,
    /// Destination path for the signed `.ordb` bundle file.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: PathBuf,
    /// Omit packaged branch and tag ref tables from the bundle.
    #[arg(long = "no-refs")]
    pub no_refs: bool,
    /// Omit packaged tags and annotated/signed tag objects from the bundle.
    #[arg(long = "no-tags")]
    pub no_tags: bool,
}

/// Arguments of `ord bundle verify`.
#[derive(Debug, Args)]
pub struct BundleVerifyArgs {
    /// Path to the `.ordb` bundle file to verify.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Fail if any verified signer or agent delegator is not locally trusted.
    #[arg(long = "trusted-only")]
    pub trusted_only: bool,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    #[arg(long = "local-trust-only")]
    pub local_trust_only: bool,
}

/// Arguments of `ord bundle list-refs`.
#[derive(Debug, Args)]
pub struct BundleListRefsArgs {
    /// Path to the `.ordb` bundle file to inspect.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    #[arg(long = "local-trust-only")]
    pub local_trust_only: bool,
}

/// Arguments of `ord bundle import`.
#[derive(Debug, Args)]
pub struct BundleImportArgs {
    /// Path to the `.ordb` bundle file to import.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Local branch to create or advance to the imported bundle tip (single-branch mode).
    #[arg(long = "branch", value_name = "NAME")]
    pub branch: Option<String>,
    /// Prefix to prepend to imported branch names (for example `incoming/`).
    #[arg(long = "prefix", value_name = "PREFIX")]
    pub prefix: Option<String>,
    /// Skip importing packaged tags.
    #[arg(long = "no-tags")]
    pub no_tags: bool,
    /// Specific revision ID or prefix inside the bundle to point `--branch` at when the bundle has multiple tips.
    #[arg(short = 'r', long = "revision", value_name = "REV")]
    pub revision: Option<String>,
    /// Allow moving an existing branch (non-fast-forward) or overwriting an existing tag.
    #[arg(short = 'f', long = "force")]
    pub force: bool,
    /// Allow importing when a verified signer is not yet trusted via `ord key import` (revoked signers are always refused).
    #[arg(long = "allow-untrusted")]
    pub allow_untrusted: bool,
    /// Evaluate only the repository-local trust store without loading the user-global key store.
    #[arg(long = "local-trust-only")]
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

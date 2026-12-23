//! `ord bundle <export | inspect | import>`: self-contained signed `.ordb`
//! change bundles for offline transfer of verified history and coding-agent
//! provenance.
//!
//! **Draft format notice:** The `.ordb` wire format (`pqvcs/change-bundle/v1`)
//! is a draft in the early developer preview and is not frozen. No forward or
//! backward compatibility is promised across preview releases. All operations
//! run strictly locally and offline with no network server or daemon.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};

use super::RunContext;
use crate::error::CliError;
use crate::repo::flush_dir;
use crate::temp_name::create_temp_file;

pub mod export;
pub mod import;
pub mod inspect;
pub mod verify;

/// Export, inspect, or import draft `.ordb` signed change bundles offline.
///
/// Draft wire format (`pqvcs/change-bundle/v1`): not frozen and not guaranteed
/// to remain compatible across early developer preview releases. Runs strictly
/// locally with no remote server, daemon, or network access.
#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Export a revision or revset and its full signed closure to a draft `.ordb` bundle.
    Export(BundleExportArgs),
    /// Verify and inspect a draft `.ordb` bundle read-only without mutating `.ord`.
    Inspect(BundleInspectArgs),
    /// Verify and import a draft `.ordb` bundle into the current repository.
    Import(BundleImportArgs),
}

/// Arguments of `ord bundle export`.
#[derive(Debug, Args)]
pub struct BundleExportArgs {
    /// Revision or revset expression to export (for example `@`, `main`, or `main..@`).
    #[arg(value_name = "REVSET")]
    pub revset: String,
    /// Destination path for the draft `.ordb` bundle file.
    #[arg(short = 'o', long = "output", value_name = "PATH")]
    pub output: PathBuf,
    /// Write the stable `ordinality.cli.v1` JSON envelope instead of text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord bundle inspect`.
#[derive(Debug, Args)]
pub struct BundleInspectArgs {
    /// Path to the draft `.ordb` bundle file to verify and inspect read-only.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Write the stable `ordinality.cli.v1` JSON envelope instead of text.
    #[arg(long)]
    pub json: bool,
}

/// Arguments of `ord bundle import`.
#[derive(Debug, Args)]
pub struct BundleImportArgs {
    /// Path to the draft `.ordb` bundle file to verify and import.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
    /// Allow importing revisions signed or delegated by keys not yet trusted in TrustStore.
    #[arg(long = "allow-untrusted")]
    pub allow_untrusted: bool,
    /// Write the stable `ordinality.cli.v1` JSON envelope instead of text.
    #[arg(long)]
    pub json: bool,
}

/// Dispatches an `ord bundle` subcommand.
pub fn bundle(command: &BundleCommand, ctx: &RunContext) -> Result<(), CliError> {
    match command {
        BundleCommand::Export(args) => export::export(args, ctx),
        BundleCommand::Inspect(args) => inspect::inspect(args, ctx),
        BundleCommand::Import(args) => import::import(args, ctx),
    }
}

/// Atomically writes `bytes` to `target` via a sibling temporary file,
/// `sync_all`, rename, and parent directory flush.
pub(crate) fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let parent = target
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| CliError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let (temp_path, mut file) = create_temp_file(parent, |suffix| format!(".ordb.tmp-{suffix}"))
        .map_err(|(path, source)| CliError::Io { path, source })?;

    if let Err(source) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: temp_path,
            source,
        });
    }
    drop(file);

    if let Err(source) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: target.to_path_buf(),
            source,
        });
    }
    flush_dir(parent)
}

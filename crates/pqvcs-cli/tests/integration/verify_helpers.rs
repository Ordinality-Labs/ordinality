//! Thin `ord verify` adapter for `pqvcs-cli` integration tests.
//!
//! Kept in `pqvcs-cli` rather than `pqvcs-cli-test-support` to avoid a
//! dependency cycle with `pqvcs_cli::commands::verify`.

use std::path::Path;

use pqvcs_cli::commands::verify::{verify_repo, Summary};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::CliError;
use pqvcs_cli_test_support::common::fixture::Hist;

/// `ord verify`'s result for the repository at `root`, opened read-only.
#[allow(dead_code)]
pub(crate) fn verify_at(root: &Path) -> Result<Summary, CliError> {
    let repo = Repo::open(root, LockMode::Read).unwrap();
    verify_repo(&repo)
}

/// Extension trait adding [`verify`](VerifyExt::verify) to [`Hist`].
#[allow(dead_code)]
pub(crate) trait VerifyExt {
    /// `ord verify`'s result on the repository as it is now.
    fn verify(&self) -> Result<Summary, CliError>;
}

impl VerifyExt for Hist {
    fn verify(&self) -> Result<Summary, CliError> {
        match &self.repo {
            Some(repo) => verify_repo(repo),
            None => verify_at(&self.root),
        }
    }
}

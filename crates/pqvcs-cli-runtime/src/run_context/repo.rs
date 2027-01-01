//! Repository opening helpers on [`RunContext`] that reuse cached discovery
//! metadata and one-shot verified handoffs.

use std::path::Path;

use pqvcs_cli_core::repo::{DiscoveredRepo, LockMode, LockProbeStatus, Repo};

use super::RunContext;
use crate::error::CliError;

impl RunContext {
    /// Opens the repository at [`Self::repo_dir`] using this context's lock
    /// timeout override and command label, deferring `.ord/oplog` ownership
    /// verification until `OpIndex` verifies the opened oplog handle or
    /// [`Repo::verify_oplog_owner`] is called.
    pub fn open_repo(&self, mode: LockMode) -> Result<Repo, CliError> {
        self.open_repo_without_oplog_check(mode)
    }

    /// Opens the repository at [`Self::repo_dir`] in a single discovery pass,
    /// selecting the [`LockMode`] via `select_mode` once the shared primary
    /// `.ord` directory and workspace `.ord` directory are located (before
    /// acquiring `.ord/lock`).
    pub fn open_repo_with_mode_selector(
        &self,
        select_mode: impl FnOnce(&Path, &Path) -> LockMode,
    ) -> Result<Repo, CliError> {
        let (cached, verified) = {
            let mut guard = self.cache.lock();
            (guard.discovered_repo.clone(), guard.verified_handoff.take())
        };
        match cached {
            Some(Some(discovered)) => Repo::open_discovered_without_oplog_check_with_mode_selector(
                &discovered,
                verified,
                select_mode,
                self.lock_timeout,
                self.command_label,
            ),
            Some(None) => Err(CliError::NoRepository),
            None => {
                let repo = Repo::open_without_oplog_check_with_mode_selector(
                    self.repo_dir(),
                    select_mode,
                    self.lock_timeout,
                    self.command_label,
                )?;
                let discovered = DiscoveredRepo::new(
                    repo.root().to_path_buf(),
                    repo.workspace_dir().to_path_buf(),
                    repo.dir().to_path_buf(),
                );
                let mut guard = self.cache.lock();
                guard.discovered_repo = Some(Some(discovered));
                guard.verified_handoff = None;
                Ok(repo)
            }
        }
    }

    /// Opens the repository at [`Self::repo_dir`] using this context's lock
    /// timeout override and command label while deferring `.ord/oplog`
    /// ownership verification until [`Repo::verify_oplog_owner`] is called.
    pub fn open_repo_without_oplog_check(&self, mode: LockMode) -> Result<Repo, CliError> {
        let (cached, verified) = {
            let mut guard = self.cache.lock();
            (guard.discovered_repo.clone(), guard.verified_handoff.take())
        };
        match cached {
            Some(Some(discovered)) => Repo::open_discovered_without_oplog_check_with_options(
                &discovered,
                verified,
                mode,
                self.lock_timeout,
                self.command_label,
            ),
            Some(None) => Err(CliError::NoRepository),
            None => {
                let repo = Repo::open_without_oplog_check_with_options(
                    self.repo_dir(),
                    mode,
                    self.lock_timeout,
                    self.command_label,
                )?;
                let discovered = DiscoveredRepo::new(
                    repo.root().to_path_buf(),
                    repo.workspace_dir().to_path_buf(),
                    repo.dir().to_path_buf(),
                );
                let mut guard = self.cache.lock();
                guard.discovered_repo = Some(Some(discovered));
                guard.verified_handoff = None;
                Ok(repo)
            }
        }
    }

    /// Opens the repository at [`Self::repo_dir`] in strictly read-only mode
    /// without blocking on `.ord/lock`, reusing any cached discovery metadata
    /// and one-shot [`pqvcs_cli_core::repo::VerifiedRepoDiscovery`] handoff.
    pub fn open_repo_read_only_nonblocking(&self) -> Result<(Repo, LockProbeStatus), CliError> {
        let (cached, verified) = {
            let mut guard = self.cache.lock();
            (guard.discovered_repo.clone(), guard.verified_handoff.take())
        };
        match cached {
            Some(Some(discovered)) => {
                Repo::open_discovered_read_only_nonblocking(&discovered, verified)
            }
            Some(None) => Err(CliError::NoRepository),
            None => match Repo::open_read_only_nonblocking(self.repo_dir()) {
                Ok((repo, status)) => {
                    let discovered = DiscoveredRepo::new(
                        repo.root().to_path_buf(),
                        repo.workspace_dir().to_path_buf(),
                        repo.dir().to_path_buf(),
                    );
                    let mut guard = self.cache.lock();
                    guard.discovered_repo = Some(Some(discovered));
                    guard.verified_handoff = None;
                    Ok((repo, status))
                }
                Err(CliError::NoRepository) => {
                    let mut guard = self.cache.lock();
                    guard.discovered_repo = Some(None);
                    guard.verified_handoff = None;
                    Err(CliError::NoRepository)
                }
                Err(err) => Err(err),
            },
        }
    }
}

//! Per-layer preference cache and lock-free repository config accessors on [`RunContext`].

use std::path::{Path, PathBuf};

use pqvcs_cli_core::prefs::{expand_tilde_path, PrefKey, Preferences};
use pqvcs_cli_core::repo::{Config, Repo};
use pqvcs_keystore::KeyStore;

use super::RunContext;
use crate::error::CliError;

impl RunContext {
    /// Reads the shared `.ord` directory path and parsed repository [`Config`]
    /// without opening or acquiring `.ord/lock`.
    ///
    /// Reuses cached repository discovery and the one-shot
    /// `VerifiedRepoDiscovery` handoff when available, and returns
    /// [`CliError::NoRepository`] when not inside a repository.
    pub fn read_repo_config(&self) -> Result<(PathBuf, Config), CliError> {
        let (cached, verified) = {
            let mut guard = self.cache.lock();
            (guard.discovered_repo.clone(), guard.verified_handoff.take())
        };
        match cached {
            Some(Some(discovered)) => {
                let config = Repo::read_discovered_config(&discovered, verified)?;
                Ok((discovered.repo_dir, config))
            }
            Some(None) => Err(CliError::NoRepository),
            None => match Repo::discover_repo_with_handoff(self.repo_dir())? {
                Some((discovered, handoff)) => {
                    let config = Repo::read_discovered_config(&discovered, Some(handoff))?;
                    let repo_dir = discovered.repo_dir.clone();
                    let mut guard = self.cache.lock();
                    guard.discovered_repo = Some(Some(discovered));
                    guard.verified_handoff = None;
                    Ok((repo_dir, config))
                }
                None => {
                    let mut guard = self.cache.lock();
                    guard.discovered_repo = Some(None);
                    guard.verified_handoff = None;
                    Err(CliError::NoRepository)
                }
            },
        }
    }

    /// Returns a clone of the cached user-global [`Preferences`] layer if
    /// layered preferences have already been attached to this context.
    pub fn cached_global_preferences(&self) -> Option<Preferences> {
        self.cache
            .lock()
            .layered_preferences
            .as_ref()
            .map(|(_, prefs)| prefs.global().clone())
    }

    /// Returns a clone of the cached repository-local [`Preferences`] layer if
    /// layered preferences have already been attached for `repo_dir`.
    pub fn cached_local_preferences(&self, repo_dir: &Path) -> Option<Preferences> {
        self.cache
            .lock()
            .layered_preferences
            .as_ref()
            .and_then(|(cached_dir, prefs)| {
                (cached_dir.as_deref() == Some(repo_dir)).then(|| prefs.local().clone())
            })
    }

    pub(super) fn key_store_from_preferences(&self) -> Result<Option<KeyStore>, CliError> {
        let repo_dir = if self.repo_dir.as_os_str().is_empty() {
            None
        } else {
            self.discover_repo_dir().ok().flatten()
        };
        let layered = self.layered_preferences(repo_dir.as_deref())?;
        let Some((raw_dir, _)) = layered.configured_get(&PrefKey::KeyDir) else {
            return Ok(None);
        };
        let trimmed = raw_dir.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let expanded = expand_tilde_path(trimmed).ok_or_else(|| {
            pqvcs_cli_core::repo::bad(
                "key.dir",
                "cannot expand '~' in key.dir: HOME/USERPROFILE is not set",
            )
        })?;
        Ok(Some(KeyStore::file(expanded)))
    }

    pub(super) fn resolve_relative_key_store(&self, store: KeyStore) -> KeyStore {
        if store.dir().is_relative() {
            KeyStore::file(self.external_dir.join(store.dir()))
        } else {
            store
        }
    }
}

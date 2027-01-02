//! Lazy Git attributes loader for `ord status` using deferred flattened entries.

use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use super::snapshot::LazyCurrentEntries;
use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::repo::Repo;
use crate::wc::state::{FlatEntries, WcState};
use crate::wc::tree::TreeCache;

/// Lazily loads Git attributes while deferring [`FlatEntries`] materialization
/// until `.gitattributes`, external attribute sources, or line-ending checks
/// actually require flattened working-copy entries.
pub(super) struct LazyStatusAttributes<'a> {
    repo: &'a Repo,
    current_entries: &'a mut LazyCurrentEntries,
    state: &'a WcState,
    config: &'a GitConfig,
    pub(super) loaded: Option<Option<Attributes>>,
}

impl<'a> LazyStatusAttributes<'a> {
    pub(super) fn new(
        repo: &'a Repo,
        current_entries: &'a mut LazyCurrentEntries,
        state: &'a WcState,
        config: &'a GitConfig,
    ) -> Self {
        Self {
            repo,
            current_entries,
            state,
            config,
            loaded: None,
        }
    }

    #[cfg(test)]
    pub(super) fn new_for_test(
        repo: &'a Repo,
        current_entries: &'a mut LazyCurrentEntries,
        config: &'a GitConfig,
    ) -> Self {
        static EMPTY_STATE: std::sync::LazyLock<WcState> =
            std::sync::LazyLock::new(WcState::default);
        Self::new(repo, current_entries, &EMPTY_STATE, config)
    }

    pub(super) fn entries(&mut self, cache: &mut TreeCache<'_>) -> Result<&FlatEntries, CliError> {
        self.current_entries.get(cache, self.state)
    }

    pub(super) fn get(
        &mut self,
        cache: &mut TreeCache<'_>,
    ) -> Result<Option<(&Attributes, &GitConfig)>, CliError> {
        if self.loaded.is_none() {
            let _ = self.current_entries.get(cache, self.state)?;
            let store = cache.store();
            if let Some(entries) = self.current_entries.materialized() {
                self.loaded = Some(status_attributes(self.repo, store, entries, self.config)?);
            }
        }
        Ok(self
            .loaded
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .map(|attrs| (attrs, self.config)))
    }

    /// Loads attributes for the LFS missing-object check, skipping
    /// [`FlatEntries`] materialization and disk/tree attribute reads when no
    /// regular/executable files exist or when no `.gitattributes`,
    /// `core.attributesFile`, or `.git/info/attributes` source is present.
    pub(super) fn get_for_lfs(
        &mut self,
        cache: &mut TreeCache<'_>,
    ) -> Result<Option<(&Attributes, &GitConfig, &FlatEntries)>, CliError> {
        let already_loaded_or_external =
            self.loaded.is_some() || self.config.has_external_attributes();
        if self.current_entries.materialized().is_none()
            && self.state.base_tree.as_ref() == Some(self.current_entries.effective_tree())
        {
            let mut has_file = false;
            let mut has_gitattributes = false;
            let mut has_unexpanded_dir = false;
            for (path, record) in self.state.records.iter() {
                if let Some((kind, _)) = record.state.entry_ref() {
                    match kind {
                        EntryKind::File | EntryKind::Executable => {
                            has_file = true;
                            if path == b".gitattributes" || path.ends_with(b"/.gitattributes") {
                                has_gitattributes = true;
                            }
                            if has_gitattributes || already_loaded_or_external {
                                break;
                            }
                        }
                        EntryKind::Directory => {
                            // Unmaterialized or pending directory records hide
                            // their subtrees from `state.records`; fall back to
                            // flattened entries so nested files/attributes are seen.
                            has_unexpanded_dir = true;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            if !has_unexpanded_dir
                && (!has_file || (!already_loaded_or_external && !has_gitattributes))
            {
                return Ok(None);
            }
        }
        let entries = self.current_entries.get(cache, self.state)?;
        let mut has_file = false;
        let mut has_gitattributes = false;
        for (path, entry) in entries.iter() {
            if matches!(entry.kind, EntryKind::File | EntryKind::Executable) {
                has_file = true;
                if path == b".gitattributes" || path.ends_with(b"/.gitattributes") {
                    has_gitattributes = true;
                }
                if has_gitattributes || already_loaded_or_external {
                    break;
                }
            }
        }
        if !has_file || (!already_loaded_or_external && !has_gitattributes) {
            return Ok(None);
        }
        if self.loaded.is_none() {
            let store = cache.store();
            if let Some(entries) = self.current_entries.materialized() {
                self.loaded = Some(status_attributes(self.repo, store, entries, self.config)?);
            }
        }
        let Some(attrs) = self.loaded.as_ref().and_then(Option::as_ref) else {
            return Ok(None);
        };
        let Some(entries) = self.current_entries.materialized() else {
            return Ok(None);
        };
        Ok(Some((attrs, self.config, entries)))
    }
}

/// Git attributes for the line-ending annotation, or `None` when an attribute
/// file cannot be read (for example `core.attributesFile` naming a
/// directory, which Git itself ignores). Status then keeps the plain
/// line-endings label instead of failing.
pub(super) fn status_attributes(
    repo: &Repo,
    store: &dyn ObjectStore,
    entries: &FlatEntries,
    config: &GitConfig,
) -> Result<Option<Attributes>, CliError> {
    match Attributes::from_entries_in(repo, store, entries.iter(), config) {
        Ok(attrs) => Ok(Some(attrs)),
        Err(CliError::Io { .. }) => Ok(None),
        Err(other) => Err(other),
    }
}

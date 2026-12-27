//! Lazy Git attributes loader for `ord status` using flattened snapshot entries.

use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::ObjectStore;

use crate::error::CliError;
use crate::git::attributes::Attributes;
use crate::git::config::GitConfig;
use crate::repo::Repo;
use crate::wc::state::FlatEntries;

/// Lazily loads Git attributes from already-flattened working-copy entries
/// without walking directory [`Tree`](pqvcs_kernel::history::Tree) objects.
pub(super) struct LazyStatusAttributes<'a> {
    repo: &'a Repo,
    entries: &'a FlatEntries,
    config: &'a GitConfig,
    pub(super) loaded: Option<Option<Attributes>>,
}

impl<'a> LazyStatusAttributes<'a> {
    pub(super) fn new(repo: &'a Repo, entries: &'a FlatEntries, config: &'a GitConfig) -> Self {
        Self {
            repo,
            entries,
            config,
            loaded: None,
        }
    }

    pub(super) fn get(
        &mut self,
        store: &dyn ObjectStore,
    ) -> Result<Option<(&Attributes, &GitConfig)>, CliError> {
        if self.loaded.is_none() {
            self.loaded = Some(status_attributes(
                self.repo,
                store,
                self.entries,
                self.config,
            )?);
        }
        Ok(self
            .loaded
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .map(|attrs| (attrs, self.config)))
    }

    /// Loads attributes for the LFS missing-object check, skipping disk and
    /// tree attribute reads when no regular/executable files exist or when no
    /// `.gitattributes`, `core.attributesFile`, or `.git/info/attributes`
    /// source is present.
    pub(super) fn get_for_lfs(
        &mut self,
        store: &dyn ObjectStore,
    ) -> Result<Option<(&Attributes, &GitConfig)>, CliError> {
        let already_loaded_or_external =
            self.loaded.is_some() || self.config.has_external_attributes();
        let mut has_file = false;
        let mut has_gitattributes = false;
        for (path, entry) in self.entries.iter() {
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
        self.get(store)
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

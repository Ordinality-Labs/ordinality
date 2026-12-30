//! Per-layer preference cache accessors on [`RunContext`].

use std::path::Path;

use pqvcs_cli_core::prefs::Preferences;

use super::RunContext;

impl RunContext {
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
}

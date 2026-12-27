//! Layered preference resolution across tracked (`.ordconfig`), global, and
//! repository-local preference files.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::agent::merge_additive_deny;
use super::{
    global_preferences_path, local_preferences_path, read_preferences_if_exists,
    read_tracked_preferences_if_exists, tracked_preferences_path, LayeredPreferences, PrefKey,
    PrefScope, Preferences,
};
use crate::error::CliError;

impl LayeredPreferences {
    /// Builds a layered view from preloaded global and local preferences (with
    /// an empty tracked layer).
    pub fn from_layers(global: Preferences, local: Preferences) -> Self {
        Self {
            tracked: Preferences::new(),
            global,
            local,
        }
    }

    /// Builds a layered view from preloaded tracked, global, and local preferences.
    #[cfg(test)]
    pub(crate) fn from_all_layers(
        tracked: Preferences,
        global: Preferences,
        local: Preferences,
    ) -> Self {
        Self {
            tracked,
            global,
            local,
        }
    }

    /// Loads global preferences and, if `repo_dir` is `Some`, tracked
    /// repository preferences from `<repo_root>/.ordconfig` and
    /// repository-local preferences from `<repo_dir>/preferences`. Missing
    /// files load as empty.
    pub fn load(repo_dir: Option<&Path>) -> Result<Self, CliError> {
        let tracked = match repo_dir.and_then(Path::parent) {
            Some(repo_root) => {
                read_tracked_preferences_if_exists(&tracked_preferences_path(repo_root))?
            }
            None => Preferences::new(),
        };
        let global = match global_preferences_path() {
            Ok(path) => read_preferences_if_exists(&path)?,
            Err(_) => Preferences::new(),
        };
        let local = match repo_dir {
            Some(dir) => read_preferences_if_exists(&local_preferences_path(dir))?,
            None => Preferences::new(),
        };
        Ok(Self {
            tracked,
            global,
            local,
        })
    }

    /// The tracked repository (`.ordconfig`) layer.
    pub fn tracked(&self) -> &Preferences {
        &self.tracked
    }

    /// The user-global layer.
    pub fn global(&self) -> &Preferences {
        &self.global
    }

    /// The repository-local layer.
    pub fn local(&self) -> &Preferences {
        &self.local
    }

    /// Resolves `key` with precedence: Local > Global > Tracked > Built-in Default.
    ///
    /// Additive deny-path keys (`agent.deny_paths` and
    /// `agent.profile.<name>.deny_paths`) merge tracked, global, and local
    /// values additively with [`PrefScope::Merged`] when multiple layers define
    /// the key.
    pub fn effective_get(&self, key: &PrefKey) -> Option<(String, PrefScope)> {
        if key.is_additive_deny() {
            let mut combined: Option<(String, PrefScope)> = None;
            for (layer, scope) in [
                (&self.tracked, PrefScope::Tracked),
                (&self.global, PrefScope::Global),
                (&self.local, PrefScope::Local),
            ] {
                if let Some(val) = layer.get(key) {
                    combined = match combined {
                        None => Some((val.to_owned(), scope)),
                        Some((existing, _)) => {
                            Some((merge_additive_deny(key, &existing, val), PrefScope::Merged))
                        }
                    };
                }
            }
            return combined;
        }
        if let Some(value) = self.local.get(key) {
            return Some((value.to_owned(), PrefScope::Local));
        }
        if let Some(value) = self.global.get(key) {
            return Some((value.to_owned(), PrefScope::Global));
        }
        if let Some(value) = self.tracked.get(key) {
            return Some((value.to_owned(), PrefScope::Tracked));
        }
        key.builtin_default()
            .map(|default| (default.to_owned(), PrefScope::Default))
    }

    /// Resolves `key` from explicit layers only (Local > Global > Tracked),
    /// ignoring built-in defaults.
    pub fn configured_get(&self, key: &PrefKey) -> Option<(&str, PrefScope)> {
        if let Some(value) = self.local.get(key) {
            return Some((value, PrefScope::Local));
        }
        if let Some(value) = self.global.get(key) {
            return Some((value, PrefScope::Global));
        }
        if let Some(value) = self.tracked.get(key) {
            return Some((value, PrefScope::Tracked));
        }
        None
    }

    /// Returns all configured effective entries in deterministic sorted order
    /// with their active source scope (`Local` overrides `Global`, which
    /// overrides `Tracked`, except additive deny-path keys which combine into
    /// `Merged`).
    pub fn effective_entries(&self) -> Vec<(String, String, PrefScope)> {
        let mut merged: BTreeMap<String, (String, PrefScope)> = BTreeMap::new();
        for (layer, scope) in [
            (&self.tracked, PrefScope::Tracked),
            (&self.global, PrefScope::Global),
            (&self.local, PrefScope::Local),
        ] {
            for (key, value) in layer.iter() {
                let key_str = key.as_key_string();
                if key.is_additive_deny()
                    && let Some((existing_val, _)) = merged.get(&key_str)
                {
                    let combined = merge_additive_deny(key, existing_val, value);
                    merged.insert(key_str, (combined, PrefScope::Merged));
                    continue;
                }
                merged.insert(key_str, (value.to_owned(), scope));
            }
        }
        merged
            .into_iter()
            .map(|(k, (v, scope))| (k, v, scope))
            .collect()
    }

    /// Returns all configured agent profile names in sorted order across
    /// tracked, global, and local layers.
    pub fn agent_profile_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for (key, _) in self
            .tracked
            .iter()
            .chain(self.global.iter())
            .chain(self.local.iter())
        {
            if let PrefKey::AgentProfile { name, .. } = key {
                names.insert(name.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Whether any `agent.profile.<name>.*` key is configured in any layer.
    pub fn has_agent_profile(&self, target: &str) -> bool {
        self.tracked
            .iter()
            .chain(self.global.iter())
            .chain(self.local.iter())
            .any(|(key, _)| matches!(key, PrefKey::AgentProfile { name, .. } if name == target))
    }

    /// Effective command aliases (`name -> value`) with local overriding global.
    /// Command aliases are forbidden in tracked `.ordconfig`.
    pub fn command_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in self.global.iter() {
            if let PrefKey::Alias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        for (key, value) in self.local.iter() {
            if let PrefKey::Alias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        out
    }

    /// Effective revset aliases (`name -> value`) with local overriding global
    /// and global overriding tracked `.ordconfig`.
    pub fn revset_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for layer in [&self.tracked, &self.global, &self.local] {
            for (key, value) in layer.iter() {
                if let PrefKey::RevsetAlias(name) = key {
                    out.insert(name.clone(), value.to_owned());
                }
            }
        }
        out
    }
}

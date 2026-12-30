//! Accessor and merge methods on [`LayeredPreferences`].

use std::collections::{BTreeMap, BTreeSet};

use super::agent::merge_additive_deny;
use super::fix;
use super::{FixToolConfig, LayeredPreferences, PrefKey, PrefScope};
use crate::error::CliError;

impl LayeredPreferences {
    /// Returns all effective entries sorted by key with their winning scope
    /// (Local overrides Global, except additive deny-path keys which combine
    /// into `Merged`).
    pub fn effective_entries(&self) -> Vec<(String, String, PrefScope)> {
        let mut merged: BTreeMap<String, (String, PrefScope)> = BTreeMap::new();
        for (key, value) in self.global.iter() {
            merged.insert(key.as_key_string(), (value.to_owned(), PrefScope::Global));
        }
        for (key, value) in self.local.iter() {
            let key_str = key.as_key_string();
            if key.is_additive_deny()
                && let Some((global_val, _)) = merged.get(&key_str)
            {
                let combined = merge_additive_deny(key, global_val, value);
                merged.insert(key_str, (combined, PrefScope::Merged));
                continue;
            }
            merged.insert(key_str, (value.to_owned(), PrefScope::Local));
        }
        merged
            .into_iter()
            .map(|(k, (v, scope))| (k, v, scope))
            .collect()
    }

    /// Returns all configured agent profile names in sorted order across both
    /// global and local layers.
    pub fn agent_profile_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for (key, _) in self.global.iter().chain(self.local.iter()) {
            if let PrefKey::AgentProfile { name, .. } = key {
                names.insert(name.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Whether any `agent.profile.<name>.*` key is configured in either layer.
    pub fn has_agent_profile(&self, target: &str) -> bool {
        self.global
            .iter()
            .chain(self.local.iter())
            .any(|(key, _)| matches!(key, PrefKey::AgentProfile { name, .. } if name == target))
    }

    /// Effective command aliases (`name -> value`) with local overriding global.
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

    /// Effective revset aliases (`name -> value`) with local overriding global.
    pub fn revset_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in self.global.iter() {
            if let PrefKey::RevsetAlias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        for (key, value) in self.local.iter() {
            if let PrefKey::RevsetAlias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        out
    }

    /// Configured `revset.trunk` override (Local > Global), if any.
    pub fn revset_trunk(&self) -> Option<&str> {
        self.configured_get(&PrefKey::RevsetTrunk).map(|(v, _)| v)
    }

    /// Configured `revset.immutable_heads` override (Local > Global), if any.
    pub fn revset_immutable_heads(&self) -> Option<&str> {
        self.configured_get(&PrefKey::RevsetImmutableHeads)
            .map(|(v, _)| v)
    }

    /// Configured `fix.default_revset` override (Local > Global), if any.
    pub fn fix_default_revset(&self) -> Option<&str> {
        self.configured_get(&PrefKey::FixDefaultRevset)
            .map(|(v, _)| v)
    }

    /// Returns all configured formatter tool names in sorted order across both
    /// global and local layers.
    pub fn fix_tool_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for (key, _) in self.global.iter().chain(self.local.iter()) {
            if let PrefKey::FixTool { name, .. } = key {
                names.insert(name.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Resolves all configured formatter tools in deterministic sorted order
    /// with Local overriding Global per field.
    pub fn resolve_fix_tools(&self) -> Result<Vec<FixToolConfig>, CliError> {
        fix::resolve_fix_tools_impl(self)
    }

    /// Whether automatic conflict resolution replay from `.ord/resolution-cache/`
    /// is enabled (Local > Global > built-in default `true`).
    pub fn merge_reuse_resolutions(&self) -> bool {
        match self.configured_get(&PrefKey::MergeReuseResolutions) {
            Some((raw, _)) => crate::repo::parse_bool_setting(raw).unwrap_or(true),
            None => true,
        }
    }

    /// Opt-in automatic `git lfs pull` after `ord switch` and `ord pull` (default `false`).
    pub fn git_auto_sync_lfs(&self) -> bool {
        self.configured_get(&PrefKey::GitAutoSyncLfs)
            .and_then(|(raw, _)| crate::repo::parse_bool_setting(raw))
            .unwrap_or(false)
    }

    /// Opt-in automatic `git submodule update --init --recursive` after `ord switch` and `ord pull` (default `false`).
    pub fn git_auto_sync_submodules(&self) -> bool {
        self.configured_get(&PrefKey::GitAutoSyncSubmodules)
            .and_then(|(raw, _)| crate::repo::parse_bool_setting(raw))
            .unwrap_or(false)
    }
}

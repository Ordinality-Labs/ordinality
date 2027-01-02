//! Accessor and merge methods on [`LayeredPreferences`] and conditional
//! helpers on [`Preferences`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::agent::merge_additive_deny;
use super::conditional::{normalize_match_target, read_repo_remote_urls, repo_root_from_dir};
use super::fix;
use super::{
    global_preferences_path, local_preferences_path, read_local_preferences_if_exists,
    read_preferences_if_exists, validate_agent_pref_value, validate_fix_pref_value,
    validate_raw_value, ConditionalBlock, FixToolConfig, PrefKey, PrefScope, Preferences,
    ScopeCondition,
};
use crate::error::CliError;
use crate::repo::bad;

impl Preferences {
    /// An empty preference set.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            conditionals: Vec::new(),
        }
    }

    /// Whether no top-level or conditional preference entries are set.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.conditionals.is_empty()
    }

    /// Looks up `key` in the top-level layer.
    pub fn get(&self, key: &PrefKey) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// Inserts or updates `key` with `value` in the top-level layer after raw
    /// and domain validation.
    pub fn set(&mut self, key: PrefKey, value: String) -> Result<(), CliError> {
        let key_str = key.as_key_string();
        validate_raw_value(&key_str, &value)?;
        validate_agent_pref_value(&key, &value)?;
        validate_fix_pref_value(&key, &value)?;
        self.entries.insert(key, value);
        Ok(())
    }

    /// Removes `key` from the top-level layer, returning its previous value if present.
    pub fn unset(&mut self, key: &PrefKey) -> Option<String> {
        self.entries.remove(key)
    }

    /// Iterates over all top-level entries in deterministic sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&PrefKey, &str)> {
        self.entries.iter().map(|(k, v)| (k, v.as_str()))
    }

    /// Conditional `[when.*]` blocks in file order.
    pub fn conditionals(&self) -> &[ConditionalBlock] {
        &self.conditionals
    }

    /// Renders top-level entries in deterministic sorted `key = value\n` format,
    /// followed by any conditional `[when.*]` blocks in file order.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (key, value) in &self.entries {
            out.push_str(&key.as_key_string());
            out.push_str(" = ");
            out.push_str(value);
            out.push('\n');
        }
        for block in &self.conditionals {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(&block.condition().render_header());
            out.push('\n');
            for (key, value) in block.iter() {
                out.push_str(&key.as_key_string());
                out.push_str(" = ");
                out.push_str(value);
                out.push('\n');
            }
        }
        out
    }

    /// Strictly parses UTF-8 preference file bytes without panicking.
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(bad("preferences", "not UTF-8"));
        };
        if text.is_empty() {
            return Ok(Self::new());
        }
        let body = text.strip_suffix('\n').unwrap_or(text);
        let mut entries = BTreeMap::new();
        let mut conditionals: Vec<ConditionalBlock> = Vec::new();
        for raw_line in body.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.starts_with('[') {
                let condition = ScopeCondition::parse_header(trimmed)?;
                conditionals.push(ConditionalBlock::new(condition));
                continue;
            }
            let Some((raw_key, value)) = line.split_once(" = ") else {
                return Err(bad(line, "expected 'key = value'"));
            };
            let key = PrefKey::parse(raw_key).map_err(|err| match err {
                CliError::ConfigUnknownKey(unknown) => bad(&unknown, "unknown preference key"),
                other => other,
            })?;
            validate_raw_value(raw_key, value)?;
            validate_agent_pref_value(&key, value)?;
            validate_fix_pref_value(&key, value)?;
            if let Some(active) = conditionals.last_mut() {
                if active.insert_parsed(key, value.to_owned()).is_some() {
                    return Err(bad(raw_key, "duplicate key"));
                }
            } else if entries.insert(key, value.to_owned()).is_some() {
                return Err(bad(raw_key, "duplicate key"));
            }
        }
        Ok(Self {
            entries,
            conditionals,
        })
    }

    /// Strictly parses repository-local preferences bytes, rejecting any
    /// `[when.*]` conditional sections.
    pub fn parse_local(bytes: &[u8]) -> Result<Self, CliError> {
        let parsed = Self::parse(bytes)?;
        if !parsed.conditionals.is_empty() {
            return Err(bad(
                "preferences",
                "conditional [when.*] sections are only allowed in global prefs",
            ));
        }
        Ok(parsed)
    }

    /// Looks up `key` in the conditional block matching `condition`, if any.
    pub fn get_conditional(&self, condition: &ScopeCondition, key: &PrefKey) -> Option<&str> {
        self.conditionals
            .iter()
            .rev()
            .filter(|block| block.condition() == condition)
            .find_map(|block| block.get(key))
    }

    /// Iterates over entries for all conditional blocks matching `condition`.
    pub fn conditional_entries(&self, condition: &ScopeCondition) -> Vec<(&PrefKey, &str)> {
        let mut merged: BTreeMap<&PrefKey, &str> = BTreeMap::new();
        for block in self
            .conditionals
            .iter()
            .filter(|b| b.condition() == condition)
        {
            for (k, v) in block.iter() {
                merged.insert(k, v);
            }
        }
        merged.into_iter().collect()
    }

    /// Inserts or updates `key` with `value` inside the conditional block for
    /// `condition`, creating the block at the end of the file if not present.
    pub fn set_conditional(
        &mut self,
        condition: ScopeCondition,
        key: PrefKey,
        value: String,
    ) -> Result<(), CliError> {
        if let Some(block) = self
            .conditionals
            .iter_mut()
            .rev()
            .find(|b| b.condition() == &condition)
        {
            return block.set(key, value);
        }
        let mut block = ConditionalBlock::new(condition);
        block.set(key, value)?;
        self.conditionals.push(block);
        Ok(())
    }

    /// Removes `key` from any conditional block matching `condition`, dropping
    /// blocks that become empty. Returns the last removed value, if any.
    pub fn unset_conditional(
        &mut self,
        condition: &ScopeCondition,
        key: &PrefKey,
    ) -> Option<String> {
        let mut removed = None;
        for block in &mut self.conditionals {
            if block.condition() == condition
                && let Some(prev) = block.unset(key)
            {
                removed = Some(prev);
            }
        }
        self.conditionals
            .retain(|b| b.condition() != condition || !b.is_empty());
        removed
    }
}

/// Merged view of user-global, matching conditional, and repository-local preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayeredPreferences {
    pub(super) global: Preferences,
    pub(super) matching_conditionals: Vec<ConditionalBlock>,
    pub(super) local: Preferences,
}

impl LayeredPreferences {
    /// Builds a layered view from preloaded global and local preferences
    /// without conditional context.
    pub fn from_layers(global: Preferences, local: Preferences) -> Self {
        Self {
            global,
            matching_conditionals: Vec::new(),
            local,
        }
    }

    /// Builds a layered view from preloaded global and local preferences,
    /// evaluating conditional blocks in `global` in file order against
    /// `match_path` and `remote_urls`.
    pub fn from_layers_with_context(
        global: Preferences,
        local: Preferences,
        match_path: Option<&Path>,
        remote_urls: &[String],
    ) -> Self {
        let normalized_target = match_path
            .filter(|_| {
                global
                    .conditionals()
                    .iter()
                    .any(|block| matches!(block.condition(), ScopeCondition::Path(_)))
            })
            .map(normalize_match_target);
        let matching_conditionals = global
            .conditionals()
            .iter()
            .filter(|block| {
                block
                    .condition()
                    .matches_with_normalized_target(normalized_target.as_deref(), remote_urls)
            })
            .cloned()
            .collect();
        Self {
            global,
            matching_conditionals,
            local,
        }
    }

    /// Loads global preferences and, if `repo_dir` is `Some`, repository-local
    /// preferences from `<repo_dir>/preferences`, evaluating matching
    /// conditional blocks against the repository root and configured remotes.
    /// Missing files load as empty.
    pub fn load(repo_dir: Option<&Path>) -> Result<Self, CliError> {
        Self::load_with_match_path(repo_dir, None)
    }

    /// Loads layered preferences, using `fallback_match_path` for `when.path`
    /// evaluation when `repo_dir` is `None` (for example outside a repository).
    pub fn load_with_match_path(
        repo_dir: Option<&Path>,
        fallback_match_path: Option<&Path>,
    ) -> Result<Self, CliError> {
        let global = match global_preferences_path() {
            Ok(path) => read_preferences_if_exists(&path)?,
            Err(_) => Preferences::new(),
        };
        let local = match repo_dir {
            Some(dir) => read_local_preferences_if_exists(&local_preferences_path(dir))?,
            None => Preferences::new(),
        };
        let match_path = repo_dir
            .map(repo_root_from_dir)
            .or(fallback_match_path)
            .filter(|p| !p.as_os_str().is_empty());
        let remote_urls = if !global.conditionals().is_empty()
            && global
                .conditionals()
                .iter()
                .any(|b| matches!(b.condition(), ScopeCondition::Remote(_)))
        {
            match_path.map(read_repo_remote_urls).unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(Self::from_layers_with_context(
            global,
            local,
            match_path,
            &remote_urls,
        ))
    }

    /// The user-global layer.
    pub fn global(&self) -> &Preferences {
        &self.global
    }

    /// Matching conditional blocks from the user-global layer, in file order.
    pub fn matching_conditionals(&self) -> &[ConditionalBlock] {
        &self.matching_conditionals
    }

    /// The repository-local layer.
    pub fn local(&self) -> &Preferences {
        &self.local
    }

    /// Resolves `key` with precedence: Local > Matching Conditional (file order) > Global > Built-in Default.
    ///
    /// Additive deny-path keys (`agent.deny_paths` and
    /// `agent.profile.<name>.deny_paths`) merge global, matching conditional,
    /// and local values additively with [`PrefScope::Merged`] when more than
    /// one layer defines the key.
    pub fn effective_get(&self, key: &PrefKey) -> Option<(String, PrefScope)> {
        if key.is_additive_deny() {
            let mut acc: Option<(String, PrefScope)> = None;
            if let Some(val) = self.global.get(key) {
                acc = Some((val.to_owned(), PrefScope::Global));
            }
            for block in &self.matching_conditionals {
                if let Some(val) = block.get(key) {
                    acc = match acc {
                        Some((existing, _)) => {
                            Some((merge_additive_deny(key, &existing, val), PrefScope::Merged))
                        }
                        None => Some((
                            val.to_owned(),
                            PrefScope::Conditional(block.condition().clone()),
                        )),
                    };
                }
            }
            if let Some(val) = self.local.get(key) {
                acc = match acc {
                    Some((existing, _)) => {
                        Some((merge_additive_deny(key, &existing, val), PrefScope::Merged))
                    }
                    None => Some((val.to_owned(), PrefScope::Local)),
                };
            }
            return acc;
        }
        if let Some((value, scope)) = self.configured_get(key) {
            return Some((value.to_owned(), scope));
        }
        key.builtin_default()
            .map(|default| (default.to_owned(), PrefScope::Default))
    }

    /// Resolves `key` from explicit layers only (Local > Matching Conditional > Global),
    /// ignoring built-in defaults.
    pub fn configured_get(&self, key: &PrefKey) -> Option<(&str, PrefScope)> {
        if let Some(value) = self.local.get(key) {
            return Some((value, PrefScope::Local));
        }
        for block in self.matching_conditionals.iter().rev() {
            if let Some(value) = block.get(key) {
                return Some((value, PrefScope::Conditional(block.condition().clone())));
            }
        }
        if let Some(value) = self.global.get(key) {
            return Some((value, PrefScope::Global));
        }
        None
    }

    /// Returns all effective entries sorted by key with their winning scope
    /// (Local overrides Matching Conditional overrides Global, except additive
    /// deny-path keys which combine into `Merged` when 2+ layers define them).
    pub fn effective_entries(&self) -> Vec<(String, String, PrefScope)> {
        let mut merged: BTreeMap<String, (String, PrefScope)> = BTreeMap::new();
        for (key, value) in self.global.iter() {
            merged.insert(key.as_key_string(), (value.to_owned(), PrefScope::Global));
        }
        for block in &self.matching_conditionals {
            let scope = PrefScope::Conditional(block.condition().clone());
            for (key, value) in block.iter() {
                let key_str = key.as_key_string();
                if key.is_additive_deny()
                    && let Some((existing_val, _)) = merged.get(&key_str)
                {
                    let combined = merge_additive_deny(key, existing_val, value);
                    merged.insert(key_str, (combined, PrefScope::Merged));
                    continue;
                }
                merged.insert(key_str, (value.to_owned(), scope.clone()));
            }
        }
        for (key, value) in self.local.iter() {
            let key_str = key.as_key_string();
            if key.is_additive_deny()
                && let Some((existing_val, _)) = merged.get(&key_str)
            {
                let combined = merge_additive_deny(key, existing_val, value);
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

    /// Returns all configured agent profile names in sorted order across
    /// global, matching conditional, and local layers.
    pub fn agent_profile_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for (key, _) in self.all_layer_entries() {
            if let PrefKey::AgentProfile { name, .. } = key {
                names.insert(name.clone());
            }
        }
        names.into_iter().collect()
    }

    /// Whether any `agent.profile.<name>.*` key is configured in any active layer.
    pub fn has_agent_profile(&self, target: &str) -> bool {
        self.all_layer_entries()
            .any(|(key, _)| matches!(key, PrefKey::AgentProfile { name, .. } if name == target))
    }

    /// Effective command aliases (`name -> value`) with local overriding
    /// matching conditionals overriding global.
    pub fn command_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in self.all_layer_entries() {
            if let PrefKey::Alias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        out
    }

    /// Effective revset aliases (`name -> value`) with local overriding
    /// matching conditionals overriding global.
    pub fn revset_aliases(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (key, value) in self.all_layer_entries() {
            if let PrefKey::RevsetAlias(name) = key {
                out.insert(name.clone(), value.to_owned());
            }
        }
        out
    }

    fn all_layer_entries(&self) -> impl Iterator<Item = (&PrefKey, &str)> {
        self.global
            .iter()
            .chain(self.matching_conditionals.iter().flat_map(|b| b.iter()))
            .chain(self.local.iter())
    }

    /// Configured `revset.trunk` override (Local > Conditional > Global), if any.
    pub fn revset_trunk(&self) -> Option<&str> {
        self.configured_get(&PrefKey::RevsetTrunk).map(|(v, _)| v)
    }

    /// Configured `revset.immutable_heads` override (Local > Conditional > Global), if any.
    pub fn revset_immutable_heads(&self) -> Option<&str> {
        self.configured_get(&PrefKey::RevsetImmutableHeads)
            .map(|(v, _)| v)
    }

    /// Configured `fix.default_revset` override (Local > Conditional > Global), if any.
    pub fn fix_default_revset(&self) -> Option<&str> {
        self.configured_get(&PrefKey::FixDefaultRevset)
            .map(|(v, _)| v)
    }

    /// Returns all configured formatter tool names in sorted order across
    /// global, matching conditional, and local layers.
    pub fn fix_tool_names(&self) -> Vec<String> {
        let mut names = BTreeSet::new();
        for (key, _) in self.all_layer_entries() {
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

    /// Whether interactive rebase automatically reorders `fixup!`/`squash!`
    /// commits below their targets (Local > Global > built-in default `false`).
    pub fn rebase_auto_squash(&self) -> bool {
        self.configured_get(&PrefKey::RebaseAutoSquash)
            .and_then(|(raw, _)| crate::repo::parse_bool_setting(raw))
            .unwrap_or(false)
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

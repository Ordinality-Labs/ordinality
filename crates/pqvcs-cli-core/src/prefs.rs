//! Layered user-global and repository-local preferences, aliases, and log
//! templates.
//!
//! Preferences are stored separately from the strict repository storage
//! configuration in `.ord/config` so storage invariants remain unchanged.
//!
//! Precedence from lowest to highest:
//! 1. Built-in defaults
//! 2. User-global preferences (`$ORD_CONFIG_HOME/preferences`, or
//!    `$XDG_CONFIG_HOME/ord/preferences`, or `~/.config/ord/preferences` on
//!    Unix; `%APPDATA%\ord\preferences` on Windows)
//! 3. Repository-local preferences (`<repo_dir>/preferences`)
//! 4. Environment variables (for example `ORD_MERGETOOL`)
//! 5. Explicit CLI flags
//!
//! File formats in Ordinality are early preview drafts.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use pqvcs_kernel::atomic_rename::{atomic_publish_file, AtomicPublishOptions};
use pqvcs_kernel::regular_file::{self, BoundedFile};

use crate::error::CliError;
use crate::repo::{bad, flush_dir};

mod agent;
mod alias;
mod template;
use agent::{merge_additive_deny, DEFAULT_AGENT_ON_SCOPE_VIOLATION_STR, DEFAULT_AGENT_TTL_STR};
pub use agent::{
    normalize_scope_pattern, parse_agent_hours, parse_agent_pattern_list, validate_agent_name,
    validate_agent_pref_value, validate_agent_profile_name, AgentDuration, ScopeViolationAction,
    DEFAULT_AGENT_HOURS_STR, DEFAULT_AGENT_NAME, DEFAULT_AGENT_SCOPE,
};
pub use template::ALL_LOG_PLACEHOLDER_NAMES;

/// Largest preference file read (64 KiB). Files larger than this are refused
/// unread to keep parsing bounded.
pub(crate) const MAX_PREFS_LEN: u64 = 64 * 1024;

/// Maximum command alias expansion depth before failing cleanly.
pub const MAX_COMMAND_ALIAS_DEPTH: usize = 8;

/// Maximum revset alias expansion depth before failing cleanly.
pub const MAX_REVSET_ALIAS_DEPTH: usize = 16;

/// Built-in default revset for `ord log` when neither `--revision` nor
/// `log.default_revset` is configured.
pub const DEFAULT_LOG_REVSET: &str = "@";

/// Built-in default color mode for `ui.color`.
const DEFAULT_UI_COLOR: &str = "auto";

/// Built-in default pager mode for `ui.pager`.
const DEFAULT_UI_PAGER: &str = "auto";

/// Built-in default timestamp format mode for `ui.time`.
const DEFAULT_UI_TIME: &str = "auto";

/// Built-in default unified diff context line count for `diff.context`.
const DEFAULT_DIFF_CONTEXT: usize = 3;

/// Built-in default unified diff context line count as a string.
const DEFAULT_DIFF_CONTEXT_STR: &str = "3";

/// Environment variable overriding the user-global configuration directory.
pub const CONFIG_HOME_ENV: &str = "ORD_CONFIG_HOME";

/// Maximum length of an alias or revset-alias identifier.
const MAX_ALIAS_NAME_LEN: usize = 64;

/// Built-in top-level `ord` subcommands that command aliases may not shadow.
pub const BUILTIN_COMMANDS: &[&str] = &[
    "init",
    "clone",
    "pull",
    "status",
    "diff",
    "show",
    "range-diff",
    "save",
    "describe",
    "squash",
    "absorb",
    "split",
    "abandon",
    "rebase",
    "merge",
    "duplicate",
    "resolve",
    "restore",
    "shelve",
    "apply",
    "undo",
    "redo",
    "log",
    "evolog",
    "op",
    "who",
    "verify",
    "provenance",
    "gc",
    "doctor",
    "config",
    "proof",
    "pr",
    "version",
    "agent",
    "hosted",
    "git",
    "file",
    "blame",
    "branch",
    "bookmark",
    "switch",
    "checkout",
    "stash",
    "tag",
    "key",
    "rehearse",
    "bisect",
    "workspace",
    "completions",
    "bugreport",
    "help",
];

/// Reserved revset symbols and function names that revset aliases may not shadow.
const RESERVED_REVSET_NAMES: &[&str] = &[
    "@",
    "all",
    "heads",
    "ancestors",
    "description",
    "author",
    "tag",
];

/// Source scope of an effective configuration or preference value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefScope {
    /// Built-in default value.
    Default,
    /// User-global preferences file.
    Global,
    /// Repository-local preferences file.
    Local,
    /// Repository storage configuration file (`.ord/config`).
    Repo,
    /// Combined additively across user-global and repository-local preferences.
    Merged,
}

impl PrefScope {
    /// Stable string label for JSON and display output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Global => "global",
            Self::Local => "local",
            Self::Repo => "repo",
            Self::Merged => "merged",
        }
    }
}

/// Supported fields under `agent.profile.<name>.<field>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AgentProfileField {
    /// Agent workload name (`name`).
    Name,
    /// Delegation duration in hours (`hours`).
    Hours,
    /// Delegation TTL duration (`ttl`, e.g. `15m`, `2h`).
    Ttl,
    /// Wall-clock command timeout (`timeout`, e.g. `30s`, `15m`).
    Timeout,
    /// Action on out-of-scope edits (`on_scope_violation`: `revert` or `keep`).
    OnScopeViolation,
    /// Comma-separated allowed repository-relative path globs (`scope`).
    Scope,
    /// Comma-separated denied repository-relative path globs (`deny_paths`).
    DenyPaths,
}

impl AgentProfileField {
    /// Parses a profile field suffix.
    pub fn parse(field: &str) -> Option<Self> {
        match field {
            "name" => Some(Self::Name),
            "hours" => Some(Self::Hours),
            "ttl" => Some(Self::Ttl),
            "timeout" => Some(Self::Timeout),
            "on_scope_violation" => Some(Self::OnScopeViolation),
            "scope" => Some(Self::Scope),
            "deny_paths" => Some(Self::DenyPaths),
            _ => None,
        }
    }

    /// Canonical string form of this profile field.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "name",
            Self::Hours => "hours",
            Self::Ttl => "ttl",
            Self::Timeout => "timeout",
            Self::OnScopeViolation => "on_scope_violation",
            Self::Scope => "scope",
            Self::DenyPaths => "deny_paths",
        }
    }
}

/// Supported preference keys in the layered preference store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrefKey {
    /// Preferred interactive commit/merge editor (`core.editor`).
    CoreEditor,
    /// Preferred author display name (`user.name`).
    UserName,
    /// Preferred author email address (`user.email`).
    UserEmail,
    /// Default terminal color mode (`ui.color`: `auto`, `always`, or `never`).
    UiColor,
    /// Default pager mode or command (`ui.pager`: `auto`, `never`, or command).
    UiPager,
    /// Default timestamp display mode (`ui.time`: `auto`, `relative`, or `utc`).
    UiTime,
    /// Default unified diff context line count (`diff.context`).
    DiffContext,
    /// Default external 2-way diff tool preset or `custom`/`env` (`diff.tool`).
    DiffTool,
    /// Custom 2-way diff tool command template (`diff.tool_cmd`).
    DiffToolCmd,
    /// Default merge tool preset or `custom`/`env` (`merge.tool`).
    MergeTool,
    /// Custom merge tool command template (`merge.tool_cmd`).
    MergeToolCmd,
    /// Default revset expression for `ord log` (`log.default_revset`).
    LogDefaultRevset,
    /// Default row template for `ord log` (`log.template`).
    LogTemplate,
    /// Default agent workload name (`agent.default_name`).
    AgentDefaultName,
    /// Default agent delegation duration in hours (`agent.default_hours`).
    AgentDefaultHours,
    /// Default agent delegation TTL (`agent.default_ttl`).
    AgentDefaultTtl,
    /// Default agent wall-clock timeout (`agent.default_timeout`).
    AgentDefaultTimeout,
    /// Default action on out-of-scope edits (`agent.on_scope_violation`).
    AgentOnScopeViolation,
    /// Default allowed repository-relative path globs (`agent.default_scope`).
    AgentDefaultScope,
    /// Baseline denied repository-relative path globs (`agent.deny_paths`).
    AgentDenyPaths,
    /// Named agent profile field (`agent.profile.<name>.<field>`).
    AgentProfile {
        /// Validated profile identifier.
        name: String,
        /// Profile field (`name`, `hours`, `scope`, or `deny_paths`).
        field: AgentProfileField,
    },
    /// Command alias (`alias.<name>`).
    Alias(String),
    /// Revset alias (`revset-alias.<name>`).
    RevsetAlias(String),
}

impl PrefKey {
    /// Static preference keys and short descriptions for shell completion.
    pub const KNOWN_KEYS: &'static [(&'static str, &'static str)] = &[
        ("core.editor", "preference: interactive commit/merge editor"),
        ("user.name", "preference: author display name"),
        ("user.email", "preference: author email address"),
        ("merge.tool", "preference: default merge tool preset"),
        ("merge.tool_cmd", "preference: custom merge tool command"),
        (
            "log.default_revset",
            "preference: default revset for ord log",
        ),
        (
            "log.template",
            "preference: default row template for ord log",
        ),
        (
            "agent.default_name",
            "preference: default agent workload name",
        ),
        (
            "agent.default_hours",
            "preference: default agent delegation hours",
        ),
        (
            "agent.default_scope",
            "preference: default allowed agent path globs",
        ),
        (
            "agent.deny_paths",
            "preference: denied repository-relative path globs",
        ),
    ];

    /// Parses a preference key string, validating namespace, profile, and alias names.
    pub fn parse(key: &str) -> Result<Self, CliError> {
        match key {
            "core.editor" => Ok(Self::CoreEditor),
            "user.name" => Ok(Self::UserName),
            "user.email" => Ok(Self::UserEmail),
            "ui.color" => Ok(Self::UiColor),
            "ui.pager" => Ok(Self::UiPager),
            "ui.time" => Ok(Self::UiTime),
            "diff.context" => Ok(Self::DiffContext),
            "diff.tool" => Ok(Self::DiffTool),
            "diff.tool_cmd" => Ok(Self::DiffToolCmd),
            "merge.tool" => Ok(Self::MergeTool),
            "merge.tool_cmd" => Ok(Self::MergeToolCmd),
            "log.default_revset" => Ok(Self::LogDefaultRevset),
            "log.template" => Ok(Self::LogTemplate),
            "agent.default_name" => Ok(Self::AgentDefaultName),
            "agent.default_hours" => Ok(Self::AgentDefaultHours),
            "agent.default_ttl" => Ok(Self::AgentDefaultTtl),
            "agent.default_timeout" => Ok(Self::AgentDefaultTimeout),
            "agent.on_scope_violation" => Ok(Self::AgentOnScopeViolation),
            "agent.default_scope" => Ok(Self::AgentDefaultScope),
            "agent.deny_paths" => Ok(Self::AgentDenyPaths),
            _ => {
                if let Some(rest) = key.strip_prefix("agent.profile.") {
                    if let Some((name, raw_field)) = rest.rsplit_once('.')
                        && let Some(field) = AgentProfileField::parse(raw_field)
                    {
                        validate_agent_profile_name(name)?;
                        return Ok(Self::AgentProfile {
                            name: name.to_owned(),
                            field,
                        });
                    }
                    return Err(CliError::ConfigUnknownKey(key.to_owned()));
                }
                if let Some(name) = key.strip_prefix("alias.") {
                    validate_command_alias_name(name)?;
                    return Ok(Self::Alias(name.to_owned()));
                }
                if let Some(name) = key.strip_prefix("revset-alias.") {
                    validate_revset_alias_name(name)?;
                    return Ok(Self::RevsetAlias(name.to_owned()));
                }
                Err(CliError::ConfigUnknownKey(key.to_owned()))
            }
        }
    }

    /// Canonical string form of this preference key.
    pub fn as_key_string(&self) -> String {
        match self {
            Self::CoreEditor => "core.editor".to_owned(),
            Self::UserName => "user.name".to_owned(),
            Self::UserEmail => "user.email".to_owned(),
            Self::UiColor => "ui.color".to_owned(),
            Self::UiPager => "ui.pager".to_owned(),
            Self::UiTime => "ui.time".to_owned(),
            Self::DiffContext => "diff.context".to_owned(),
            Self::DiffTool => "diff.tool".to_owned(),
            Self::DiffToolCmd => "diff.tool_cmd".to_owned(),
            Self::MergeTool => "merge.tool".to_owned(),
            Self::MergeToolCmd => "merge.tool_cmd".to_owned(),
            Self::LogDefaultRevset => "log.default_revset".to_owned(),
            Self::LogTemplate => "log.template".to_owned(),
            Self::AgentDefaultName => "agent.default_name".to_owned(),
            Self::AgentDefaultHours => "agent.default_hours".to_owned(),
            Self::AgentDefaultTtl => "agent.default_ttl".to_owned(),
            Self::AgentDefaultTimeout => "agent.default_timeout".to_owned(),
            Self::AgentOnScopeViolation => "agent.on_scope_violation".to_owned(),
            Self::AgentDefaultScope => "agent.default_scope".to_owned(),
            Self::AgentDenyPaths => "agent.deny_paths".to_owned(),
            Self::AgentProfile { name, field } => {
                format!("agent.profile.{name}.{}", field.as_str())
            }
            Self::Alias(name) => format!("alias.{name}"),
            Self::RevsetAlias(name) => format!("revset-alias.{name}"),
        }
    }

    /// Built-in default value for this key, if any.
    pub fn builtin_default(&self) -> Option<&'static str> {
        match self {
            Self::UiColor => Some(DEFAULT_UI_COLOR),
            Self::UiPager => Some(DEFAULT_UI_PAGER),
            Self::UiTime => Some(DEFAULT_UI_TIME),
            Self::DiffContext => Some(DEFAULT_DIFF_CONTEXT_STR),
            Self::LogDefaultRevset => Some(DEFAULT_LOG_REVSET),
            Self::AgentDefaultName => Some(DEFAULT_AGENT_NAME),
            Self::AgentDefaultHours => Some(DEFAULT_AGENT_HOURS_STR),
            Self::AgentDefaultTtl => Some(DEFAULT_AGENT_TTL_STR),
            Self::AgentOnScopeViolation => Some(DEFAULT_AGENT_ON_SCOPE_VIOLATION_STR),
            Self::AgentDefaultScope => Some(DEFAULT_AGENT_SCOPE),
            _ => None,
        }
    }

    /// Whether this key combines additively across global and local layers.
    pub fn is_additive_deny(&self) -> bool {
        matches!(
            self,
            Self::AgentDenyPaths
                | Self::AgentProfile {
                    field: AgentProfileField::DenyPaths,
                    ..
                }
        )
    }
}

/// Validates a command alias name: non-empty ASCII identifier that does not
/// shadow any built-in `ord` subcommand.
pub(crate) fn validate_command_alias_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("alias.{name}"),
            "alias name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    if is_builtin_command(name) {
        return Err(bad(
            &format!("alias.{name}"),
            "cannot shadow a built-in command",
        ));
    }
    Ok(())
}

/// Validates a revset alias name: non-empty ASCII identifier that does not
/// shadow reserved revset symbols or functions.
pub fn validate_revset_alias_name(name: &str) -> Result<(), CliError> {
    if !is_valid_alias_ident(name) {
        return Err(bad(
            &format!("revset-alias.{name}"),
            "revset alias name must be 1..=64 ASCII letters, digits, '-' or '_' starting with a letter or digit",
        ));
    }
    if RESERVED_REVSET_NAMES.contains(&name) {
        return Err(bad(
            &format!("revset-alias.{name}"),
            "cannot shadow a built-in revset symbol or function",
        ));
    }
    Ok(())
}

fn is_valid_alias_ident(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_ALIAS_NAME_LEN {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `name` is a built-in top-level `ord` subcommand.
pub fn is_builtin_command(name: &str) -> bool {
    BUILTIN_COMMANDS.contains(&name)
}

/// Validates that a preference value can be safely stored on a single line.
pub fn validate_raw_value(key: &str, value: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(bad(key, "value cannot be empty"));
    }
    if value.bytes().any(|b| matches!(b, b'\n' | b'\r' | b'\0')) {
        return Err(bad(key, "value cannot contain newlines or NUL bytes"));
    }
    Ok(())
}

/// Parses and validates a `diff.context` preference value (non-negative integer).
pub fn parse_diff_context(value: &str) -> Result<usize, CliError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad(
            "diff.context",
            "expected a non-negative integer context line count",
        ));
    }
    value
        .parse::<usize>()
        .map_err(|_| bad("diff.context", "context line count is too large"))
}

/// Resolves the effective unified diff context line count with precedence:
/// explicit `-U`/`--context` > local/global `diff.context` > [`DEFAULT_DIFF_CONTEXT`].
pub fn resolve_diff_context(
    explicit: Option<usize>,
    prefs: &LayeredPreferences,
) -> Result<usize, CliError> {
    if let Some(lines) = explicit {
        return Ok(lines);
    }
    if let Some((raw, _)) = prefs.configured_get(&PrefKey::DiffContext) {
        return parse_diff_context(raw);
    }
    Ok(DEFAULT_DIFF_CONTEXT)
}

/// Parsed contents of a single preferences file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preferences {
    entries: BTreeMap<PrefKey, String>,
}

impl Preferences {
    /// An empty preference set.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Whether no preference entries are set.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Looks up `key` in this single layer.
    pub fn get(&self, key: &PrefKey) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    /// Inserts or updates `key` with `value` after raw and domain validation.
    pub fn set(&mut self, key: PrefKey, value: String) -> Result<(), CliError> {
        let key_str = key.as_key_string();
        validate_raw_value(&key_str, &value)?;
        validate_agent_pref_value(&key, &value)?;
        self.entries.insert(key, value);
        Ok(())
    }

    /// Removes `key`, returning its previous value if present.
    pub fn unset(&mut self, key: &PrefKey) -> Option<String> {
        self.entries.remove(key)
    }

    /// Iterates over all entries in deterministic sorted order.
    pub fn iter(&self) -> impl Iterator<Item = (&PrefKey, &str)> {
        self.entries.iter().map(|(k, v)| (k, v.as_str()))
    }

    /// Renders all entries in deterministic sorted `key = value\n` format.
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (key, value) in &self.entries {
            out.push_str(&key.as_key_string());
            out.push_str(" = ");
            out.push_str(value);
            out.push('\n');
        }
        out
    }

    /// Strictly parses UTF-8 preference file bytes without panicking.
    ///
    /// Accepts empty files, blank lines, `#` comment lines, and `key = value`
    /// lines. Rejects invalid UTF-8, malformed lines, duplicate keys, unknown
    /// keys, shadowed built-ins, and control bytes (`\0`, `\r`, `\n`).
    pub fn parse(bytes: &[u8]) -> Result<Self, CliError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(bad("preferences", "not UTF-8"));
        };
        if text.is_empty() {
            return Ok(Self::new());
        }
        let body = text.strip_suffix('\n').unwrap_or(text);
        let mut entries = BTreeMap::new();
        for raw_line in body.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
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
            if entries.insert(key, value.to_owned()).is_some() {
                return Err(bad(raw_key, "duplicate key"));
            }
        }
        Ok(Self { entries })
    }
}

/// Merged view of user-global and repository-local preferences.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LayeredPreferences {
    global: Preferences,
    local: Preferences,
}

impl LayeredPreferences {
    /// Builds a layered view from preloaded global and local preferences.
    pub fn from_layers(global: Preferences, local: Preferences) -> Self {
        Self { global, local }
    }

    /// Loads global preferences and, if `repo_dir` is `Some`, repository-local
    /// preferences from `<repo_dir>/preferences`. Missing files load as empty.
    pub fn load(repo_dir: Option<&Path>) -> Result<Self, CliError> {
        let global = match global_preferences_path() {
            Ok(path) => read_preferences_if_exists(&path)?,
            Err(_) => Preferences::new(),
        };
        let local = match repo_dir {
            Some(dir) => read_preferences_if_exists(&local_preferences_path(dir))?,
            None => Preferences::new(),
        };
        Ok(Self { global, local })
    }

    /// The user-global layer.
    pub fn global(&self) -> &Preferences {
        &self.global
    }

    /// The repository-local layer.
    pub fn local(&self) -> &Preferences {
        &self.local
    }

    /// Resolves `key` with precedence: Local > Global > Built-in Default.
    ///
    /// Additive deny-path keys (`agent.deny_paths` and
    /// `agent.profile.<name>.deny_paths`) merge global and local values
    /// additively with [`PrefScope::Merged`] when both layers define the key.
    pub fn effective_get(&self, key: &PrefKey) -> Option<(String, PrefScope)> {
        if key.is_additive_deny() {
            return match (self.global.get(key), self.local.get(key)) {
                (Some(global), Some(local)) => {
                    Some((merge_additive_deny(key, global, local), PrefScope::Merged))
                }
                (None, Some(local)) => Some((local.to_owned(), PrefScope::Local)),
                (Some(global), None) => Some((global.to_owned(), PrefScope::Global)),
                (None, None) => None,
            };
        }
        if let Some(value) = self.local.get(key) {
            return Some((value.to_owned(), PrefScope::Local));
        }
        if let Some(value) = self.global.get(key) {
            return Some((value.to_owned(), PrefScope::Global));
        }
        key.builtin_default()
            .map(|default| (default.to_owned(), PrefScope::Default))
    }

    /// Resolves `key` from explicit layers only (Local > Global), ignoring
    /// built-in defaults.
    pub fn configured_get(&self, key: &PrefKey) -> Option<(&str, PrefScope)> {
        if let Some(value) = self.local.get(key) {
            return Some((value, PrefScope::Local));
        }
        if let Some(value) = self.global.get(key) {
            return Some((value, PrefScope::Global));
        }
        None
    }

    /// Returns all configured effective entries in deterministic sorted order
    /// with their active source scope (`Local` overrides `Global`, except
    /// additive deny-path keys which combine into `Merged`).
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
}

/// Resolves the user-global preferences file path using `crate::env::var_os`.
///
/// Order:
/// 1. `$ORD_CONFIG_HOME/preferences`
/// 2. Unix: `$XDG_CONFIG_HOME/ord/preferences`, then `$HOME/.config/ord/preferences`
/// 3. Windows: `%APPDATA%\ord\preferences`
pub fn global_preferences_path() -> Result<PathBuf, CliError> {
    if let Some(dir) = non_empty_env(CONFIG_HOME_ENV) {
        return Ok(PathBuf::from(dir).join("preferences"));
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = non_empty_env("APPDATA") {
            return Ok(PathBuf::from(appdata).join("ord").join("preferences"));
        }
        Err(bad(
            "preferences",
            "cannot locate global preferences directory: set ORD_CONFIG_HOME or APPDATA",
        ))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
            return Ok(PathBuf::from(xdg).join("ord").join("preferences"));
        }
        if let Some(home) = non_empty_env("HOME") {
            return Ok(PathBuf::from(home)
                .join(".config")
                .join("ord")
                .join("preferences"));
        }
        Err(bad(
            "preferences",
            "cannot locate global preferences directory: set ORD_CONFIG_HOME, XDG_CONFIG_HOME, or HOME",
        ))
    }
}

/// Path to the repository-local preferences file inside `repo_dir`.
pub fn local_preferences_path(repo_dir: &Path) -> PathBuf {
    repo_dir.join("preferences")
}

fn non_empty_env(name: &str) -> Option<OsString> {
    crate::env::var_os(name).filter(|v| !v.is_empty())
}

/// Reads and parses a preferences file if it exists, returning an empty
/// [`Preferences`] when the file does not exist.
pub fn read_preferences_if_exists(path: &Path) -> Result<Preferences, CliError> {
    let bytes = match regular_file::read_bounded_following_symlinks(path, MAX_PREFS_LEN) {
        Ok(BoundedFile::Bytes(bytes)) => bytes,
        Ok(BoundedFile::NotFound) => return Ok(Preferences::new()),
        Ok(BoundedFile::TooLarge) => return Err(bad("preferences", "too long")),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source: io::Error::new(io::ErrorKind::InvalidData, "expected a regular file"),
            });
        }
        Err(source) => {
            return Err(CliError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    Preferences::parse(&bytes)
}

/// Atomically writes `prefs` to `path` using a sibling temporary file,
/// `sync_all`, rename, and directory flush.
pub fn write_preferences(path: &Path, prefs: &Preferences) -> Result<(), CliError> {
    let (parent, bytes) = prepare_preferences_write(path, prefs)?;
    atomic_publish_file(
        path,
        &bytes,
        AtomicPublishOptions::default()
            .with_temp_prefix("preferences.tmp")
            .with_sync_parent_dir(false),
    )
    .map_err(|err| CliError::Io {
        path: err.path,
        source: err.source,
    })?;
    flush_dir(parent)?;
    Ok(())
}

/// Atomically writes `prefs` to `path` via a sibling temporary file and rename
/// without issuing per-file or parent-directory fsyncs. Callers must follow
/// this with a durability barrier (such as a coalesced `syncfs` or explicit
/// file/directory sync).
pub fn write_preferences_unsynced(path: &Path, prefs: &Preferences) -> Result<(), CliError> {
    let (parent, bytes) = prepare_preferences_write(path, prefs)?;
    let (temp_path, mut file) = crate::temp_name::create_prefixed_temp_file(
        parent,
        crate::temp_name::PREFERENCES_TEMP_PREFIX,
    )
    .map_err(|(err_path, source)| CliError::Io {
        path: err_path,
        source,
    })?;
    if let Err(source) = std::io::Write::write_all(&mut file, &bytes) {
        drop(file);
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: temp_path,
            source,
        });
    }
    drop(file);
    if let Err(source) = pqvcs_kernel::atomic_rename::rename_with_retry(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(CliError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}

fn prepare_preferences_write<'a>(
    path: &'a Path,
    prefs: &Preferences,
) -> Result<(&'a Path, Vec<u8>), CliError> {
    let rendered = prefs.render();
    let bytes = rendered.into_bytes();
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PREFS_LEN) {
        return Err(bad("preferences", "too long"));
    }
    Preferences::parse(&bytes)?;

    let parent = path.parent().ok_or_else(|| CliError::Io {
        path: path.to_path_buf(),
        source: io::Error::new(
            io::ErrorKind::InvalidInput,
            "preferences path has no parent directory",
        ),
    })?;
    fs::create_dir_all(parent).map_err(|source| CliError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    Ok((parent, bytes))
}

/// Splits a command alias value into `ord` argument tokens without invoking a
/// shell. Supports single quotes, double quotes, and backslash escapes.
pub fn tokenize_alias_value(input: &str) -> Result<Vec<String>, CliError> {
    alias::tokenize_alias_value_impl(input)
}

/// Expands a command alias `name` into an `ord` argument vector, enforcing
/// built-in command precedence, cycle detection, and [`MAX_COMMAND_ALIAS_DEPTH`].
///
/// Returns `Ok(None)` when `name` is a built-in command or not a defined alias.
pub fn expand_command_alias(
    name: &str,
    aliases: &BTreeMap<String, String>,
) -> Result<Option<Vec<String>>, CliError> {
    alias::expand_command_alias_impl(name, aliases)
}

/// Supported placeholders in an `ord log` formatting template.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogPlaceholder {
    /// Full Change_ID (`{change_id}`).
    ChangeId,
    /// Short 8-character Change_ID prefix (`{change_id_short}`, `{change}`).
    ChangeIdShort,
    /// Full Revision hex digest (`{revision}`, `{commit_id}`).
    Revision,
    /// Short 12-character Revision hex prefix (`{revision_short}`, `{rev}`).
    RevisionShort,
    /// UTC timestamp (`{time}`).
    Time,
    /// Signer label (`{signer}`).
    Signer,
    /// Escaped revision description (`{description}`, `{desc}`).
    Description,
    /// Comma-separated escaped branch names (`{branches}`).
    Branches,
    /// Comma-separated escaped tag names (`{tags}`).
    Tags,
    /// Mapped short Git commit hex, if colocated (`{git}`).
    Git,
    /// Escaped observed Git author, if any (`{git_author}`).
    GitAuthor,
    /// Escaped observed Git committer, if any (`{git_committer}`).
    GitCommitter,
    /// Operation tag (`rescue` / `run closed`), if any (`{op_tag}`).
    OpTag,
    /// `@` for the working-copy revision, empty otherwise (`{working_copy}`).
    WorkingCopy,
}

impl LogPlaceholder {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "change_id" => Some(Self::ChangeId),
            "change_id_short" | "change" => Some(Self::ChangeIdShort),
            "revision" | "commit_id" => Some(Self::Revision),
            "revision_short" | "rev" => Some(Self::RevisionShort),
            "time" => Some(Self::Time),
            "signer" => Some(Self::Signer),
            "description" | "desc" => Some(Self::Description),
            "branches" => Some(Self::Branches),
            "tags" => Some(Self::Tags),
            "git" => Some(Self::Git),
            "git_author" => Some(Self::GitAuthor),
            "git_committer" => Some(Self::GitCommitter),
            "op_tag" => Some(Self::OpTag),
            "working_copy" => Some(Self::WorkingCopy),
            _ => None,
        }
    }
}

/// One segment of a parsed [`LogTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateSegment {
    /// Literal text.
    Literal(String),
    /// A revision field placeholder.
    Placeholder(LogPlaceholder),
}

/// Parsed, validated `ord log` formatting template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTemplate {
    segments: Vec<TemplateSegment>,
}

impl LogTemplate {
    /// Parses and validates a `log.template` preference value without panicking.
    ///
    /// Returns [`CliError::Config`] with key `"log.template"` (preserving
    /// `stable_kind() == "invalid_config"`), safe escaping via
    /// [`crate::display::escape`], caret underlines, typo hints, and the full
    /// untruncated placeholder list.
    pub fn parse(input: &str) -> Result<Self, CliError> {
        template::parse_template_segments(input)
            .map(|segments| Self { segments })
            .map_err(|diag| CliError::Config {
                key: "log.template".to_owned(),
                value: diag,
            })
    }

    /// Parses and validates a CLI `-T` / `--template` argument without panicking.
    ///
    /// Decoupled from `log.template` config errors so CLI diagnostics report
    /// CLI template context with caret underlines, typo hints, and the full
    /// untruncated placeholder list.
    pub fn parse_cli(input: &str) -> Result<Self, CliError> {
        template::parse_template_segments(input)
            .map(|segments| Self { segments })
            .map_err(CliError::InvalidTemplate)
    }

    /// Returns the parsed template segments.
    pub fn segments(&self) -> &[TemplateSegment] {
        &self.segments
    }
}

#[cfg(test)]
mod tests;
